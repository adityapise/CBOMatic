package dev.cbomatic.analyzers.manifest

import com.reandroid.arsc.item.StringItem
import dev.cbomatic.api.Limits

/** A per-file parser limit was hit (§4.7); the analyzer turns it into `BUDGET_EXCEEDED` + `LIMIT-HIT`. */
public class ParseLimitException(public val code: String, public val entry: String) : RuntimeException("$code $entry")

/** The file is not valid AXML, ARSC or protobuf. */
public class MalformedResourceException(public val entry: String, detail: String) : RuntimeException("MANIFEST-MALFORMED $entry: $detail")

/**
 * Checks binary resource chunks (AXML, `resources.arsc`) **before** ARSCLib reads them (P05 decision 2): every
 * string pool's claimed count must be ≤ `--max-pool-strings` and fit in the chunk's bytes; over one file, the pairs of
 * equal strings, the open XML elements and the table entries are bounded (C22, C23); type and type-spec
 * entry counts, the table's package count, string lengths, bag sizes and XML attributes must fit too. Nothing is
 * allocated for a claimed count. Android ignores the type of an AXML file's outer chunk, so its content is checked
 * whatever the type says; a resource table must be one ([checkTable]), because ARSCLib reads any chunk as a table.
 *
 * ARSCLib takes chunks by their type, with one exception: the first two chunks of a package are read as its type-name
 * and key-name pools. They are checked as pools whatever their type says; a sound pool with another type stays readable.
 * A package or overlayable header must hold its fields, because ARSCLib reads all of them and continues behind them.
 * ARSCLib puts equal strings of a pool into one list, which costs their number squared; it reads elements by recursion.
 */
public object ResChunkCheck {
    private const val STRING_POOL = 0x0001
    private const val TABLE = 0x0002
    private const val XML = 0x0003
    private const val PACKAGE = 0x0200
    private const val TYPE = 0x0201
    private const val TYPE_SPEC = 0x0202
    private const val HEADER = 8
    private const val MAX_DEPTH = 4
    private const val PACKAGE_POOLS = 2
    private const val TABLE_HEADER = 12

    /** `ResTable_package` before `typeIdOffset` was added: the smallest package header. */
    private const val PACKAGE_HEADER = 284
    private const val START_ELEMENT = 0x0102
    private const val END_ELEMENT = 0x0103
    private const val ATTR_EXT = 20
    private const val ATTRIBUTE = 20
    private const val LIBRARY = 0x0203
    private const val OVERLAYABLE = 0x0204
    private const val OVERLAYABLE_POLICY = 0x0205
    private const val STAGED_ALIAS = 0x0206
    private const val LIBRARY_ENTRY = 260
    private const val STAGED_ALIAS_ENTRY = 8

    /**
     * `ResTable_overlayable_header`: two names of 256 UTF-16 units behind the chunk header. AOSP wrote an 8-byte header
     * for a few weeks in 2018 (75e20dda, ef5673a4); Android 10 and later refuse it. Android 9 and older do not know the
     * chunk and skip it by its size, so such a table would load there; it is refused all the same, because ARSCLib
     * reads the fields whatever the header says.
     */
    private const val OVERLAYABLE_HEADER = 1032

    /** The chunks whose content ARSCLib reads as chunks again. */
    private val CONTAINERS = setOf(TABLE, XML, PACKAGE, OVERLAYABLE)

    /** A style is a list of 12-byte spans up to this mark. */
    private const val SPAN = 12
    private const val SPAN_END = 0xffffffffL

    /** `ResStringPool_header`, `ResTable_type` and `ResTable_entry` flags. */
    private const val UTF8_FLAG = 0x100L
    /** ARSCLib and Android take the offset form from the low two bits together: 3 means 32-bit offsets. */
    private const val OFFSET_FORM = 0x03
    private const val SPARSE = 0x01
    private const val OFFSET16 = 0x02
    private const val COMPLEX_FLAG = 0x01
    private const val COMPACT_FLAG = 0x08

    /** `Res_value`, and in an XML attribute the offset of its size. */
    private const val VALUE = 8
    private const val ATTRIBUTE_VALUE = 12

    /** The offset of an entry that does not exist. */
    private const val NO_ENTRY = 0xffffffffL
    private const val NO_ENTRY16 = 0xffff

    /** `ResTable_entry`, `ResTable_map_entry` and `ResTable_map`. */
    private const val ENTRY = 8
    private const val MAP_ENTRY = 16
    private const val MAP_VALUE = 12

    /** Build tools share a few equal strings; only a crafted file shares so much that the total is this many times its size. */
    private const val SHARING = 4L

    public const val CODE: String = "LIMIT-POOL-STRINGS"
    public const val ENTRIES_CODE: String = "LIMIT-TABLE-ENTRIES"

    /** A slot with an entry counts as this many empty ones. */
    private const val ENTRY_UNITS = 3L

    /**
     * Whoever lists the strings asks every chunk of a type for each id of that type. A step is far cheaper than a slot
     * (about 12 ns), so this many times the limit is allowed: about 0.4 s, and no real app comes near it.
     */
    private const val WALK_STEPS = 10L

    /** What is counted over one file. */
    private class Tally(val limits: Limits) {
        var equalPairs = 0L
        var openElements = 0
        var tablePools = 0
        var entryUnits = 0L

        /** Per type id: the number of its chunks and its highest number of slots. */
        val types = mutableMapOf<Int, LongArray>()
        var walkSteps = 0L
        val utf8 = Decoder(true)
        val utf16 = Decoder(false)
    }

    /** ARSCLib's own decoding: strings are equal here exactly when they are equal in its lists. */
    private class Decoder(utf8: Boolean) : StringItem(utf8) {
        fun text(b: ByteArray): String = decodeString(b).orEmpty()
    }

    /** A binary XML file. */
    public fun check(b: ByteArray, limits: Limits, entry: String) {
        if (b.size < HEADER) throw MalformedResourceException(entry, "too short")
        walk(b, 0, b.size, 0, Tally(limits), entry, pools = 0)
    }

    /** A `resources.arsc` file. */
    public fun checkTable(b: ByteArray, limits: Limits, entry: String) {
        if (b.size < TABLE_HEADER || u16(b, 0) != TABLE) throw MalformedResourceException(entry, "not a resource table")
        walk(b, 0, b.size, 0, Tally(limits), entry, pools = 0, table = true)
    }

    /** The chunks in [from, to); the first [pools] of them are read as string pools whatever their type says. */
    private fun walk(b: ByteArray, from: Int, to: Int, depth: Int, tally: Tally, entry: String, pools: Int, table: Boolean = false) {
        // An XML file inside an element is read on its own: its end tags close nothing outside it, and what it leaves
        // open ends with it.
        val outside = tally.openElements
        var pos = from
        var index = 0
        while (pos + HEADER <= to) {
            val positional = index++ < pools
            val type = if (positional) STRING_POOL else u16(b, pos)
            val headerSize = u16(b, pos + 2)
            val size = u32(b, pos + 4)
            if (headerSize < HEADER || size < headerSize || size > (to - pos).toLong()) throw MalformedResourceException(entry, "chunk bounds")
            val end = pos + size.toInt()
            when (type) {
                STRING_POOL -> {
                    if (headerSize < 28) throw MalformedResourceException(entry, "string pool header")
                    // ARSCLib reads one pool beside the packages and then stays on the next for ever (found by
                    // AxmlFuzzTest). Android uses the first and skips the others.
                    if (table && !positional && depth <= 1 && ++tally.tablePools > 1) throw MalformedResourceException(entry, "second string pool")
                    val strings = u32(b, pos + 8)
                    val styles = u32(b, pos + 12)
                    if (strings > tally.limits.maxPoolStrings) throw ParseLimitException(CODE, entry)
                    if ((strings + styles) * 4 > size - headerSize) throw MalformedResourceException(entry, "string pool count")
                    checkStrings(b, pos, end, strings.toInt(), tally, entry)
                    checkStyles(b, pos, end, strings.toInt(), styles.toInt(), entry)
                }
                TYPE, TYPE_SPEC -> {
                    if (headerSize < 16) throw MalformedResourceException(entry, "type header")
                    // Sparse/16-bit offsets use 2 bytes per entry at least.
                    if (u32(b, pos + 12) * 2 > size - headerSize) throw MalformedResourceException(entry, "type entry count")
                    if (type == TYPE) checkMaps(b, pos, end, tally, entry)
                }
                START_ELEMENT -> {
                    // `ResXMLTree_attrExt` follows the header; the platform refuses the file on the same condition.
                    if (headerSize < 16 || size - headerSize < ATTR_EXT) throw MalformedResourceException(entry, "element header")
                    val ext = pos + headerSize
                    val attributes = u16(b, ext + 12).toLong() * maxOf(u16(b, ext + 10), ATTRIBUTE)
                    if (attributes > 0 && u16(b, ext + 8) + attributes > size - headerSize) throw MalformedResourceException(entry, "attribute count")
                    checkValues(b, ext, end, SHARING * size, entry)
                    if (++tally.openElements > AxmlConvert.MAX_DEPTH) throw MalformedResourceException(entry, "XML nesting")
                }
                // ARSCLib closes the open element at any end tag, whatever its name.
                END_ELEMENT -> if (tally.openElements > outside) tally.openElements--
                LIBRARY, STAGED_ALIAS -> {
                    if (headerSize < 12) throw MalformedResourceException(entry, "package chunk header")
                    val itemSize = if (type == LIBRARY) LIBRARY_ENTRY else STAGED_ALIAS_ENTRY
                    if (u32(b, pos + 8) * itemSize > size - headerSize) throw MalformedResourceException(entry, "package chunk count")
                }
                OVERLAYABLE_POLICY -> {
                    if (headerSize < 16) throw MalformedResourceException(entry, "overlayable header")
                    if (u32(b, pos + 12) * 4 > size - headerSize) throw MalformedResourceException(entry, "overlayable count")
                }
                TABLE -> {
                    if (headerSize < TABLE_HEADER) throw MalformedResourceException(entry, "table header")
                    if (u32(b, pos + 8) * PACKAGE_HEADER > size - headerSize) throw MalformedResourceException(entry, "package count")
                }
                PACKAGE -> if (table && headerSize < PACKAGE_HEADER) throw MalformedResourceException(entry, "package header")
                OVERLAYABLE -> if (table && headerSize < OVERLAYABLE_HEADER) throw MalformedResourceException(entry, "overlayable header")
                else -> Unit
            }
            if (!positional && (depth == 0 || type in CONTAINERS)) {
                // ARSCLib reads XML files inside XML files to any depth; what is below the limit is not left unchecked.
                if (depth == MAX_DEPTH) throw MalformedResourceException(entry, "chunk nesting")
                val children = if (table && type == PACKAGE) PACKAGE_POOLS else 0
                walk(b, pos + headerSize, end, depth + 1, tally, entry, children, table)
            }
            pos = end
        }
        if (depth > 0) tally.openElements = outside
    }

    /**
     * ARSCLib allocates the length each string claims. A string must fit in the pool, and because offsets may be shared
     * the lengths together may be at most [SHARING] times the pool. Offsets outside the pool are left to ARSCLib, which
     * gives the empty text for them, as for an offset of -1. Equal strings are counted in pairs (C22).
     */
    private fun checkStrings(b: ByteArray, pos: Int, end: Int, count: Int, tally: Tally, entry: String) {
        val utf8 = u32(b, pos + 16) and UTF8_FLAG != 0L
        val start = start(b, pos, end, 20, count, entry)
        val offsets = pos + u16(b, pos + 2)
        val decoder = if (utf8) tally.utf8 else tally.utf16
        val seen = HashMap<String, Int>()
        var total = 0L
        for (i in 0 until count) {
            val at = start + offset(b, offsets + 4 * i, entry)
            var text = ""
            if (at <= end - 4) {
                val length = stringBytes(b, at.toInt(), utf8)
                if (length > end - at) throw MalformedResourceException(entry, "string length")
                total += length
                if (total > SHARING * (end - pos)) throw ParseLimitException(CODE, entry)
                text = decoder.text(stringItem(b, at.toInt(), end, length.toInt(), utf8))
            }
            val before = seen.merge(text, 1, Int::plus)!! - 1
            tally.equalPairs += before
            if (tally.equalPairs > tally.limits.maxEqualStringPairs) throw ParseLimitException(CODE, entry)
        }
    }

    /** The bytes ARSCLib takes for the string at [p]: length prefix, [length] bytes and the end mark, zero past [end]. */
    private fun stringItem(b: ByteArray, p: Int, end: Int, length: Int, utf8: Boolean): ByteArray {
        val size = if (utf8) {
            val first = if (b[p] < 0) 2 else 1
            first + (if (b[p + first] < 0) 2 else 1) + length + 1
        } else {
            (if (u16(b, p) and 0x8000 != 0) 4 else 2) + length + 2
        }
        return ByteArray(size).also { b.copyInto(it, 0, p, minOf(p + size, end)) }
    }

    /**
     * ARSCLib creates an object for every span of every style up to the end mark. Styles may share spans, so together
     * they may take at most [SHARING] times the pool, like the strings.
     */
    private fun checkStyles(b: ByteArray, pos: Int, end: Int, strings: Int, count: Int, entry: String) {
        val start = start(b, pos, end, 24, count, entry)
        val offsets = pos + u16(b, pos + 2) + 4 * strings
        var total = 0L
        for (i in 0 until count) {
            var at = start + offset(b, offsets + 4 * i, entry)
            while (at <= end - 4 && u32(b, at.toInt()) != SPAN_END) {
                total += SPAN
                if (total > SHARING * (end - pos)) throw ParseLimitException(CODE, entry)
                at += SPAN
            }
        }
    }

    /** Where the data of the chunk at [pos] starts, from the header field at [field]; it must be inside the chunk if used. */
    private fun start(b: ByteArray, pos: Int, end: Int, field: Int, count: Int, entry: String): Long {
        val start = u32(b, pos + field)
        if (count > 0 && start > end - pos) throw MalformedResourceException(entry, "data start")
        return pos + start
    }

    /** A 32-bit offset. ARSCLib adds it as an `Int`: one above 2^31 would wrap around to other data. */
    private fun offset(b: ByteArray, p: Int, entry: String): Long {
        val offset = u32(b, p)
        if (offset > Int.MAX_VALUE && offset != NO_ENTRY) throw MalformedResourceException(entry, "offset")
        return offset
    }

    /** Bytes of the string at [p] without its length prefix; the caller made sure that 4 bytes can be read. */
    private fun stringBytes(b: ByteArray, p: Int, utf8: Boolean): Long {
        if (!utf8) {
            val first = u16(b, p)
            val chars = if (first and 0x8000 == 0) first.toLong() else (first and 0x7fff).toLong() shl 16 or u16(b, p + 2).toLong()
            return chars * 2
        }
        // Two lengths of one or two bytes each: UTF-16 units, then UTF-8 bytes.
        val second = p + if (b[p] < 0) 2 else 1
        val first = b[second].toInt() and 0xff
        return (if (first and 0x80 == 0) first else (first and 0x7f shl 8) or (b[second + 1].toInt() and 0xff)).toLong()
    }

    /**
     * ARSCLib reserves the size each attribute value claims, then steps back to the next attribute. It never starts before
     * byte [ATTRIBUTE] of the element. Only what is above the normal size counts, so a sound file adds nothing.
     */
    private fun checkValues(b: ByteArray, ext: Int, end: Int, max: Long, entry: String) {
        val first = ext + maxOf(u16(b, ext + 8), ATTRIBUTE)
        val step = u16(b, ext + 10)
        var excess = 0L
        for (i in 0 until u16(b, ext + 12)) {
            val at = first + i.toLong() * step + ATTRIBUTE_VALUE
            if (at > end - 2) return
            excess += maxOf(u16(b, at.toInt()) - VALUE, 0)
            if (excess > max) throw MalformedResourceException(entry, "attribute value size")
        }
    }

    /**
     * `ResTable_type`: a bag entry claims a number of 12-byte values; the values must fit, shared ones as in [checkStrings].
     * ARSCLib also reserves the size each entry header and value claims. Only what is above the normal size is added: apps
     * with optimised resources let many entries share one, and that must not count.
     */
    private fun checkMaps(b: ByteArray, pos: Int, end: Int, tally: Tally, entry: String) {
        val headerSize = u16(b, pos + 2)
        // The header ends with a `ResTable_config`, which starts with its own size.
        if (headerSize < 24 || u32(b, pos + 20) > headerSize - 20) throw MalformedResourceException(entry, "type header")
        val flags = b[pos + 9].toInt()
        val count = u32(b, pos + 12).toInt()
        val start = start(b, pos, end, 16, count, entry)
        val offsets = pos + headerSize
        val form = flags and OFFSET_FORM
        val short = form == SPARSE || form == OFFSET16
        val step = if (form == OFFSET16) 2 else 4
        var total = 0L
        var slots = count
        if (form == SPARSE) {
            // Each id up to the highest index is a slot: whoever reads the table walks them all.
            var highest = -1
            for (i in 0 until count) {
                val slot = offsets + step * i
                if (slot > end - step) break
                highest = maxOf(highest, u16(b, slot))
            }
            countEntries(tally, maxOf(highest + 1 - count, 0).toLong(), entry)
            slots = highest + 1
        }
        countWalk(tally, b[pos + 8].toInt() and 0xff, slots, entry)
        for (i in 0 until count) {
            val slot = offsets + step * i
            if (slot > end - step) return
            // A sparse slot is the entry index, then the offset; 16-bit offsets count in units of four bytes.
            val offset = when {
                !short -> offset(b, slot, entry)
                step == 2 && u16(b, slot) == NO_ENTRY16 -> NO_ENTRY
                else -> u16(b, slot + step - 2) * 4L
            }
            // ARSCLib makes an object for every slot, and a larger one for an entry; shared entries are one each (C23).
            countEntries(tally, if (offset == NO_ENTRY) 1 else ENTRY_UNITS, entry)
            val at = start + offset
            if (offset == NO_ENTRY || at >= end) continue
            if (at > end - ENTRY) throw MalformedResourceException(entry, "entry")
            val p = at.toInt()
            val entryFlags = u16(b, p + 2)
            // ARSCLib reads a bag whenever this flag is set, also together with the compact flag (which aapt2 never writes).
            val bag = entryFlags and COMPLEX_FLAG != 0
            val compact = entryFlags and COMPACT_FLAG != 0
            if (bag && at > end - MAP_ENTRY) throw MalformedResourceException(entry, "entry")
            // A compact entry's first field is its key, not its size.
            val normal = if (bag) MAP_ENTRY else ENTRY
            val header = if (compact) normal else u16(b, p)
            total += maxOf(header - normal, 0)
            var value = at + header
            if (bag) {
                val count = u32(b, p + 12)
                if (count * MAP_VALUE > end - at - MAP_ENTRY) throw MalformedResourceException(entry, "bag value count")
                total += count * MAP_VALUE
                if (total > SHARING * (end - pos)) throw MalformedResourceException(entry, "bag value count")
                // Each value is a name and a `Res_value`, read one behind the other by their sizes.
                for (n in 0 until count.toInt()) {
                    if (value > end - 6) break
                    val length = u16(b, value.toInt() + 4)
                    total += maxOf(length - VALUE, 0)
                    value += 4 + maxOf(length, VALUE)
                }
            } else if (!compact && value <= end - 2) {
                total += maxOf(u16(b, value.toInt()) - VALUE, 0)
            }
            if (total > SHARING * (end - pos)) throw MalformedResourceException(entry, "entry size")
        }
    }

    private fun countWalk(tally: Tally, type: Int, slots: Int, entry: String) {
        val t = tally.types.getOrPut(type) { LongArray(2) }
        tally.walkSteps -= t[0] * t[1]
        t[0]++
        t[1] = maxOf(t[1], slots.toLong())
        tally.walkSteps += t[0] * t[1]
        if (tally.walkSteps > WALK_STEPS * ENTRY_UNITS * tally.limits.maxTableEntries) throw ParseLimitException(ENTRIES_CODE, entry)
    }

    private fun countEntries(tally: Tally, units: Long, entry: String) {
        tally.entryUnits += units
        if (tally.entryUnits > ENTRY_UNITS * tally.limits.maxTableEntries) throw ParseLimitException(ENTRIES_CODE, entry)
    }

    private fun u16(b: ByteArray, p: Int): Int = (b[p].toInt() and 0xff) or ((b[p + 1].toInt() and 0xff) shl 8)

    private fun u32(b: ByteArray, p: Int): Long = (u16(b, p).toLong()) or (u16(b, p + 2).toLong() shl 16)
}

/**
 * Counts protobuf messages **before** parsing (P05 decision 3): every length-delimited field whose bytes parse as
 * wire format counts as a message, at every depth up to the recursion limit. An upper bound (some strings parse as
 * wire format too), computed without allocating per field.
 */
public object PbMessageCount {
    public const val CODE: String = "LIMIT-PB-MESSAGES"
    public const val RECURSION_LIMIT: Int = 64

    /** Message count of [b]; throws [ParseLimitException] above [max], [MalformedResourceException] if not protobuf. */
    public fun count(b: ByteArray, max: Long, entry: String): Long {
        val w = Walker(b, max, entry)
        if (!w.walk(0, b.size, 0)) throw MalformedResourceException(entry, "not protobuf")
        return w.n
    }

    private class Walker(private val b: ByteArray, private val max: Long, private val entry: String) {
        var n = 0L
        private var pos = 0
        private var value = 0L

        /** True if [from, to) is valid wire format; nested counts are rolled back if a nested range is not. */
        fun walk(from: Int, to: Int, depth: Int): Boolean {
            val mark = n
            pos = from
            while (pos < to) {
                if (!varint(to)) return rollback(mark, depth)
                val tag = value
                if (tag ushr 3 == 0L) return rollback(mark, depth)
                when ((tag and 7).toInt()) {
                    WT_VARINT -> if (!varint(to)) return rollback(mark, depth)
                    WT_I64 -> pos += 8
                    WT_I32 -> pos += 4
                    WT_LEN -> {
                        if (!varint(to) || value < 0 || value > (to - pos).toLong()) return rollback(mark, depth)
                        val end = pos + value.toInt()
                        n++
                        if (n > max) throw ParseLimitException(CODE, entry)
                        if (depth + 1 < RECURSION_LIMIT && end > pos) walk(pos, end, depth + 1)
                        pos = end
                    }
                    else -> return rollback(mark, depth)
                }
                if (pos > to) return rollback(mark, depth)
            }
            return true
        }

        private fun rollback(mark: Long, depth: Int): Boolean {
            if (depth > 0) n = mark
            return false
        }

        private fun varint(to: Int): Boolean {
            var v = 0L
            var shift = 0
            while (pos < to && shift < 64) {
                val x = b[pos++].toInt()
                v = v or ((x and 0x7f).toLong() shl shift)
                if (x and 0x80 == 0) {
                    value = v
                    return true
                }
                shift += 7
            }
            return false
        }
    }

    private const val WT_VARINT = 0
    private const val WT_I64 = 1
    private const val WT_LEN = 2
    private const val WT_I32 = 5
}
