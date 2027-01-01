package dev.cbomatic.analyzers.plist

import java.math.BigInteger

/**
 * The binary format `bplist00`: objects, then a table of their offsets, then a trailer of 32 bytes. An object is read
 * once however often it is used, and counted every time. A set, a UID and a null do not belong to an Info.plist and
 * are [PlistError.UNSUPPORTED].
 */
internal class BinaryPlist(private val data: ByteArray, private val limits: PlistLimits, private val budget: Budget) {
    /** A read object: [values] after expansion, [height] levels from here down. */
    private class Node(val value: PValue, val values: Long, val height: Int)

    private var offsetSize = 0
    private var refSize = 0
    private var objects = 0
    private var table = 0
    private var nodes = arrayOfNulls<Node>(0)
    private var open = BooleanArray(0)

    /** The next byte of the object that is being read. */
    private var at = 0

    fun read(): PValue {
        if (data.size < HEADER + TRAILER) stop(PlistError.MALFORMED)
        if (data[6] != '0'.code.toByte() || data[7] != '0'.code.toByte()) stop(PlistError.UNSUPPORTED)
        val trailer = data.size - TRAILER
        offsetSize = data[trailer + 6].toInt()
        refSize = data[trailer + 7].toInt()
        if (offsetSize !in 1..8 || refSize !in 1..8) stop(PlistError.MALFORMED)
        val count = number(trailer + 8, 8)
        val top = number(trailer + 16, 8)
        val tableAt = number(trailer + 24, 8)
        if (tableAt < HEADER || tableAt > trailer) stop(PlistError.MALFORMED)
        table = tableAt.toInt()
        if (count < 1 || count > (trailer - table) / offsetSize || top < 0 || top >= count) stop(PlistError.MALFORMED)
        objects = count.toInt()
        nodes = arrayOfNulls(objects)
        open = BooleanArray(objects)
        return node(top.toInt(), 1).value
    }

    /** [size] bytes at [from], big-endian; negative when 8 bytes have the top bit set. The caller checks the range. */
    private fun number(from: Int, size: Int): Long {
        var out = 0L
        for (i in from until from + size) out = out shl 8 or (data[i].toLong() and 0xff)
        return out
    }

    /** Moves [at] to the object [index] and returns its marker byte. */
    private fun seek(index: Int): Int {
        val offset = number(table + index * offsetSize, offsetSize)
        if (offset < HEADER || offset >= table) stop(PlistError.MALFORMED)
        at = offset.toInt()
        return data[at++].toInt() and 0xff
    }

    /** The start of [size] bytes of the object, which must lie before the table. */
    private fun take(size: Long): Int {
        if (size < 0 || size > table - at) stop(PlistError.MALFORMED)
        return at.also { at += size.toInt() }
    }

    /** The count of a marker: its low half, or for 15 the integer that follows. At most what fits in units of [unit]. */
    private fun count(marker: Int, unit: Int): Int {
        var count = (marker and 15).toLong()
        if (count == 15L) {
            val head = data[take(1)].toInt() and 0xff
            if (head shr 4 != 1 || head and 15 > 3) stop(PlistError.MALFORMED)
            val size = 1 shl (head and 15)
            count = number(take(size.toLong()), size)
        }
        if (count < 0 || count > (table - at) / unit) stop(PlistError.MALFORMED)
        return count.toInt()
    }

    private fun node(index: Int, depth: Int): Node {
        if (depth > limits.maxDepth) stop(PlistError.TOO_DEEP)
        nodes[index]?.let {
            if (depth + it.height - 1 > limits.maxDepth) stop(PlistError.TOO_DEEP)
            return it
        }
        if (open[index]) stop(PlistError.CIRCLE)
        open[index] = true
        budget.charge(1)
        val marker = seek(index)
        val node = when (marker shr 4) {
            0xA -> array(marker, depth)
            0xD -> dictionary(marker, depth)
            else -> Node(leaf(marker), 1, 1)
        }
        open[index] = false
        nodes[index] = node
        return node
    }

    private fun references(count: Int): IntArray {
        budget.charge(count.toLong())
        return IntArray(count) {
            val ref = number(take(refSize.toLong()), refSize)
            if (ref < 0 || ref >= objects) stop(PlistError.MALFORMED)
            ref.toInt()
        }
    }

    /** The count of a container. Its items are all values, so a count at the limit is refused before they are read. */
    private fun size(marker: Int, unit: Int): Int =
        count(marker, unit).also { if (it >= limits.maxValues) stop(PlistError.TOO_MANY_VALUES) }

    private fun array(marker: Int, depth: Int): Node {
        val refs = references(size(marker, refSize))
        val items = ArrayList<PValue>(refs.size)
        var values = 1L
        var height = 1
        for (ref in refs) {
            val child = node(ref, depth + 1)
            values = plus(values, child.values)
            height = maxOf(height, child.height + 1)
            items.add(child.value)
        }
        return Node(PValue.Items(items), values, height)
    }

    private fun dictionary(marker: Int, depth: Int): Node {
        val count = size(marker, 2 * refSize)
        val keys = references(count)
        val refs = references(count)
        val entries = LinkedHashMap<String, PValue>()
        var values = 1L
        var height = 1
        for (i in 0 until count) {
            val key = key(keys[i])
            val child = node(refs[i], depth + 1)
            values = plus(values, child.values)
            height = maxOf(height, child.height + 1)
            // Two key objects can hold one long text, and each lookup compares it.
            budget.charge(key.length.toLong())
            entries[key] = if (key in entries) PValue.Twice else child.value
        }
        return Node(PValue.Dict(entries), values, height)
    }

    /** A dictionary key must be a string. It is no value, so it has no depth and no count. */
    private fun key(index: Int): String {
        nodes[index]?.let { return (it.value as? PValue.Text)?.value ?: stop(PlistError.MALFORMED) }
        budget.charge(1)
        val marker = seek(index)
        if (marker shr 4 != 5 && marker shr 4 != 6) stop(PlistError.MALFORMED)
        val text = leaf(marker) as PValue.Text
        nodes[index] = Node(text, 1, 1)
        return text.value
    }

    private fun plus(values: Long, more: Long): Long {
        if (more > limits.maxValues - values) stop(PlistError.TOO_MANY_VALUES)
        return values + more
    }

    private fun leaf(marker: Int): PValue {
        val low = marker and 15
        return when (marker shr 4) {
            0x0 -> when (marker) {
                0x08 -> PValue.Bool(false)
                0x09 -> PValue.Bool(true)
                else -> stop(PlistError.UNSUPPORTED)
            }
            0x1 -> PValue.Whole(integer(low))
            0x2 -> PValue.Real(
                when (low) {
                    2 -> Float.fromBits(number(take(4), 4).toInt()).toDouble()
                    3 -> Double.fromBits(number(take(8), 8))
                    else -> stop(PlistError.MALFORMED)
                },
            )
            0x3 -> if (marker == 0x33) PValue.Date(Double.fromBits(number(take(8), 8))) else stop(PlistError.MALFORMED)
            0x4 -> {
                val size = count(marker, 1)
                budget.charge(size.toLong())
                val from = take(size.toLong())
                PValue.Data(data.copyOfRange(from, from + size))
            }
            0x5 -> {
                val size = count(marker, 1)
                budget.charge(size.toLong())
                val from = take(size.toLong())
                if ((from until from + size).any { data[it] < 0 }) stop(PlistError.MALFORMED)
                PValue.Text(String(data, from, size, Charsets.US_ASCII))
            }
            0x6 -> {
                val size = count(marker, 2) * 2
                budget.charge(size.toLong())
                val from = take(size.toLong())
                PValue.Text(String(CharArray(size / 2) { number(from + 2 * it, 2).toInt().toChar() }))
            }
            else -> stop(PlistError.UNSUPPORTED)
        }
    }

    /** 1, 2 and 4 bytes are unsigned; 8 and 16 are two's complement. */
    private fun integer(low: Int): BigInteger {
        if (low > 4) stop(PlistError.MALFORMED)
        val size = 1 shl low
        val from = take(size.toLong())
        return if (size < 8) BigInteger.valueOf(number(from, size)) else BigInteger(data.copyOfRange(from, from + size))
    }

    private companion object {
        const val HEADER = 8
        const val TRAILER = 32
    }
}
