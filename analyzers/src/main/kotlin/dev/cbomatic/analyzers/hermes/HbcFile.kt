package dev.cbomatic.analyzers.hermes

import java.security.MessageDigest

/** Why a file could not be read as Hermes bytecode. */
public enum class HbcError {
    NOT_HERMES,

    /** The form for binary patches: its offsets are differences from the one before. Hermes does not run it. */
    DELTA_FORM,
    UNSUPPORTED_VERSION,
    TRUNCATED,
    SECTION_OUT_OF_RANGE,
    STRING_OUT_OF_RANGE,
    FUNCTION_OUT_OF_RANGE,
}

public class HbcException(public val code: HbcError) : Exception(code.name)

/** The parts of a file between the header and the hash, in file order. Function bodies are given per function. */
public enum class HbcSection {
    FUNCTION_HEADERS,
    STRING_KINDS,
    IDENTIFIER_HASHES,
    SMALL_STRINGS,
    OVERFLOW_STRINGS,
    STRING_STORAGE,

    /** The array buffer in 96, the literal value buffer in 98 and 99. */
    LITERAL_VALUES,
    OBJECT_KEYS,

    /** 96 only. */
    OBJECT_VALUES,

    /** 98 and 99 only. */
    OBJECT_SHAPES,
    BIGINT_TABLE,
    BIGINT_STORAGE,
    REGEXP_TABLE,
    REGEXP_STORAGE,
    COMMONJS_MODULES,
    FUNCTION_SOURCES,
    DEBUG_INFO,
}

/** [size] bytes from byte [offset] of the file. */
public data class HbcRange(val offset: Int, val size: Int)

/** One string of the string table. [length] counts characters; [text] decodes them each time it is called. */
public class HbcString internal constructor(
    private val bytes: ByteArray,
    public val index: Int,
    /** Where the string starts, in bytes from the start of the string storage. */
    public val offset: Int,
    public val length: Int,
    public val isUtf16: Boolean,
    private val at: Int,
) {
    /**
     * Character for character: unpaired surrogates are kept, and a byte of a one-byte string is one character.
     * Check [length] first: strings may share bytes, so the sum over all strings can far exceed the file.
     */
    public fun text(): String = text(length)

    /** The first [max] characters of [text], without decoding the rest. */
    public fun text(max: Int): String = String(
        CharArray(minOf(length, max)) { i ->
            if (isUtf16) {
                ((bytes[at + 2 * i].toInt() and 0xff) or (bytes[at + 2 * i + 1].toInt() and 0xff shl 8)).toChar()
            } else {
                (bytes[at + i].toInt() and 0xff).toChar()
            }
        },
    )
}

/**
 * One function. [offset] and [size] are its instructions, without the jump tables behind them. Several functions may
 * have the same body (the compiler stores identical code once); two different bodies never overlap.
 */
public data class HbcFunction(
    val index: Int,
    val offset: Int,
    val size: Int,
    /** Includes `this`. */
    val parameters: Int,
    /** Index into [HbcFile.strings]. */
    val name: Int,
    val flags: Int,
    /**
     * Where the exception table of the function starts, if [flags] say it has one: the byte behind the large header, or
     * what the small header gives in 96. -1 if there is no such place. Not checked: [HbcCode] checks it.
     */
    val infoOffset: Int,
    /** The size of the frame: the registers the instructions may name. Not checked against them. */
    val registers: Int,
)

/**
 * A Hermes bytecode file of version 96, 98 or 99, in execution form. The layout is that of
 * `BytecodeFileFormat.h` in facebook/hermes (MIT), tags hermes-v0.17.0, hermes-v250829098.0.19 and
 * hermes-v260318099.0.9.
 *
 * The bytes come from strangers. [read] checks every table, string and function header before it returns, and throws
 * only [HbcException]. The object keeps the array it was given, which must not change afterwards, and copies nothing:
 * [strings] and [functions] are decoded on access. [read] does not check the SHA-1 at the end of the file: [hashMatches]
 * does.
 */
public class HbcFile private constructor(
    internal val bytes: ByteArray,
    public val version: Int,
    public val globalFunction: Int,
    public val strings: List<HbcString>,
    public val functions: List<HbcFunction>,
    public val sections: Map<HbcSection, HbcRange>,
    /** Bytes after the length the header gives. Hermes ignores them; nothing here reads them. */
    public val trailingBytes: Int,
) {
    /**
     * Whether the last 20 bytes of the file (of the length its header gives) are the SHA-1 of everything before them.
     * Hermes does not check this when it runs a file, so a file that fails it can still run.
     */
    public fun hashMatches(): Boolean {
        val footer = bytes.size - trailingBytes - 20
        val hash = MessageDigest.getInstance("SHA-1").apply { update(bytes, 0, footer) }.digest()
        return hash.indices.all { hash[it] == bytes[footer + it] }
    }

    public companion object {
        private const val MAGIC = 0x1F1903C103BC1FC6L
        private const val HEADER = 128
        private const val FOOTER = 20
        private const val LARGE = 0x20

        public fun read(bytes: ByteArray): HbcFile {
            if (bytes.size < 8) fail(HbcError.NOT_HERMES)
            val magic = u32(bytes, 0) or (u32(bytes, 4) shl 32)
            if (magic == MAGIC.inv()) fail(HbcError.DELTA_FORM)
            if (magic != MAGIC) fail(HbcError.NOT_HERMES)
            if (bytes.size < 12) fail(HbcError.TRUNCATED)
            val version = u32(bytes, 8)
            if (version != 96L && version != 98L && version != 99L) fail(HbcError.UNSUPPORTED_VERSION)
            if (bytes.size < HEADER + FOOTER) fail(HbcError.TRUNCATED)
            val fileLength = u32(bytes, 32)
            if (fileLength > bytes.size) fail(HbcError.TRUNCATED)
            if (fileLength < HEADER + FOOTER) fail(HbcError.SECTION_OUT_OF_RANGE)
            return Layout(bytes, version.toInt(), fileLength.toInt() - FOOTER).read()
        }

        private fun fail(code: HbcError): Nothing = throw HbcException(code)

        private fun u8(bytes: ByteArray, at: Int): Int = bytes[at].toInt() and 0xff

        private fun u32(bytes: ByteArray, at: Int): Long =
            (u8(bytes, at) or (u8(bytes, at + 1) shl 8) or (u8(bytes, at + 2) shl 16) or (u8(bytes, at + 3) shl 24))
                .toLong() and 0xffffffffL
    }

    /** [limit] is where the footer starts. */
    private class Layout(private val bytes: ByteArray, private val version: Int, private val limit: Int) {
        private val old = version == 96
        private val sections = LinkedHashMap<HbcSection, HbcRange>()
        private var position = HEADER.toLong()

        private fun header(at: Int): Long = u32(bytes, at)

        /** The next table: aligned to 4, and [count] entries of [entry] bytes must fit before the footer. */
        private fun section(name: HbcSection, count: Long, entry: Int): HbcRange {
            position = (position + 3) and 3L.inv()
            val size = count * entry
            if (size > limit - position) fail(HbcError.SECTION_OUT_OF_RANGE)
            val range = HbcRange(position.toInt(), size.toInt())
            sections[name] = range
            position += size
            return range
        }

        fun read(): HbcFile {
            val functionCount = header(40)
            val stringCount = header(52)
            val overflowCount = header(56)
            if (functionCount == 0L || header(36) >= functionCount) fail(HbcError.FUNCTION_OUT_OF_RANGE)
            val smallHeader = if (old) 16 else 12
            val functionTable = section(HbcSection.FUNCTION_HEADERS, functionCount, smallHeader)
            section(HbcSection.STRING_KINDS, header(44), 4)
            section(HbcSection.IDENTIFIER_HASHES, header(48), 4)
            val small = section(HbcSection.SMALL_STRINGS, stringCount, 4)
            val overflow = section(HbcSection.OVERFLOW_STRINGS, overflowCount, 8)
            val storage = section(HbcSection.STRING_STORAGE, header(60), 1)
            section(HbcSection.LITERAL_VALUES, header(80), 1)
            section(HbcSection.OBJECT_KEYS, header(84), 1)
            if (old) {
                section(HbcSection.OBJECT_VALUES, header(88), 1)
            } else {
                section(HbcSection.OBJECT_SHAPES, header(88), 8)
            }
            section(HbcSection.BIGINT_TABLE, header(64), 8)
            section(HbcSection.BIGINT_STORAGE, header(68), 1)
            section(HbcSection.REGEXP_TABLE, header(72), 8)
            section(HbcSection.REGEXP_STORAGE, header(76), 1)
            section(HbcSection.COMMONJS_MODULES, header(if (old) 96 else 100), 8)
            section(HbcSection.FUNCTION_SOURCES, header(if (old) 100 else 104), 8)

            // Bodies and large headers lie between the last table and the debug info.
            val tablesEnd = position
            val debug = header(if (old) 104 else 108)
            if (debug < tablesEnd || debug > limit) fail(HbcError.SECTION_OUT_OF_RANGE)
            sections[HbcSection.DEBUG_INFO] = HbcRange(debug.toInt(), limit - debug.toInt())

            val strings = Strings(bytes, stringCount.toInt(), overflowCount, small.offset, overflow.offset, storage)
            strings.forEach { _ -> } // Decoding an entry checks it.

            val functions = Functions(
                bytes, version, functionCount.toInt(), functionTable.offset, tablesEnd, debug, stringCount,
            )
            functions.check()
            return HbcFile(
                bytes, version, header(36).toInt(), strings, functions, sections, bytes.size - limit - FOOTER,
            )
        }
    }

    private class Strings(
        private val bytes: ByteArray,
        override val size: Int,
        private val overflowCount: Long,
        private val small: Int,
        private val overflow: Int,
        private val storage: HbcRange,
    ) : AbstractList<HbcString>() {
        override fun get(index: Int): HbcString {
            if (index < 0 || index >= size) throw IndexOutOfBoundsException("string $index of $size")
            val entry = u32(bytes, small + 4 * index)
            val utf16 = entry and 1L != 0L
            var offset = entry shr 1 and 0x7fffff
            var length = entry shr 24
            if (length == 0xffL) {
                // The offset field is then an index into the overflow table.
                if (offset >= overflowCount) fail(HbcError.STRING_OUT_OF_RANGE)
                val at = overflow + 8 * offset.toInt()
                offset = u32(bytes, at)
                length = u32(bytes, at + 4)
            }
            if (offset + length * (if (utf16) 2 else 1) > storage.size) fail(HbcError.STRING_OUT_OF_RANGE)
            return HbcString(bytes, index, offset.toInt(), length.toInt(), utf16, storage.offset + offset.toInt())
        }
    }

    private class Functions(
        private val bytes: ByteArray,
        private val version: Int,
        override val size: Int,
        private val table: Int,
        private val tablesEnd: Long,
        private val debug: Long,
        private val stringCount: Long,
    ) : AbstractList<HbcFunction>() {
        private val old = version == 96
        private val smallSize = if (old) 16 else 12

        // The packed `FunctionHeader` struct, which differs in all three versions.
        private val largeSize = when (version) {
            96 -> 31
            98 -> 37
            else -> 36
        }

        /** Where the large header of function [index] is, or -1 if its small header holds everything. */
        private fun largeAt(index: Int): Long {
            val at = table + smallSize * index
            if (u8(bytes, at + smallSize - 1) and LARGE == 0) return -1
            val offset = u32(bytes, at) and 0x1ffffff
            return if (old) {
                ((u32(bytes, at + 8) and 0x1ffffff shl 16) or offset) and 0xffffffffL
            } else {
                (u32(bytes, at + 4) shr 14 and 0xff shl 24) or offset
            }
        }

        override fun get(index: Int): HbcFunction {
            if (index < 0 || index >= size) throw IndexOutOfBoundsException("function $index of $size")
            val large = largeAt(index)
            val offset: Long
            val length: Long
            val parameters: Long
            val name: Long
            val flags: Int
            val info: Long
            val registers: Long
            if (large >= 0) {
                if (large % 4 != 0L || large < tablesEnd || large > debug - largeSize) {
                    fail(HbcError.FUNCTION_OUT_OF_RANGE)
                }
                val at = large.toInt()
                offset = u32(bytes, at)
                parameters = u32(bytes, at + 4)
                length = u32(bytes, at + if (old) 8 else 12)
                name = u32(bytes, at + if (old) 12 else 16)
                flags = u8(bytes, at + largeSize - 1)
                registers = u32(bytes, at + if (old) 20 else 28)
                // Hermes looks behind the large header in every version. The field of 96 only leads to the header itself.
                info = (large + largeSize + 3) and 3L.inv()
            } else {
                val at = table + smallSize * index
                val first = u32(bytes, at)
                val second = u32(bytes, at + 4)
                offset = first and 0x1ffffff
                parameters = if (old) first shr 25 else first shr 25 and 0x1f
                length = second and if (old) 0x7fff else 0x3fff
                name = if (old) second shr 15 else second shr 14 and 0xff
                flags = u8(bytes, at + smallSize - 1)
                info = if (old) u32(bytes, at + 8) and 0x1ffffff else -1
                registers = if (old) u32(bytes, at + 8) shr 25 else u8(bytes, at + 8).toLong()
            }
            val counts = maxOf(parameters, registers)
            if (offset < tablesEnd || offset + length > debug || counts > Int.MAX_VALUE) {
                fail(HbcError.FUNCTION_OUT_OF_RANGE)
            }
            if (name >= stringCount) fail(HbcError.STRING_OUT_OF_RANGE)
            val infoOffset = if (info in 0..bytes.size) info.toInt() else -1
            return HbcFunction(
                index, offset.toInt(), length.toInt(), parameters.toInt(), name.toInt(), flags, infoOffset,
                registers.toInt(),
            )
        }

        /**
         * Reads every header once. The compiler writes all bodies, then the large headers in function order, so a large
         * header that lies in a body or on another large header is refused. So are bodies that partly share bytes.
         */
        fun check() {
            val bodies = LongArray(size)
            var bodyEnd = 0L
            var firstLarge = debug
            var largeEnd = tablesEnd
            for (i in 0 until size) {
                val function = get(i)
                bodies[i] = (function.offset.toLong() shl 32) or function.size.toLong()
                bodyEnd = maxOf(bodyEnd, function.offset.toLong() + function.size)
                val large = largeAt(i)
                if (large >= 0) {
                    if (large < largeEnd) fail(HbcError.FUNCTION_OUT_OF_RANGE)
                    firstLarge = minOf(firstLarge, large)
                    largeEnd = large + largeSize
                }
            }
            if (bodyEnd > firstLarge) fail(HbcError.FUNCTION_OUT_OF_RANGE)
            bodies.sort()
            var end = 0L
            for (i in bodies.indices) {
                if (i > 0 && bodies[i] == bodies[i - 1]) continue
                val offset = bodies[i] ushr 32
                if (offset < end) fail(HbcError.FUNCTION_OUT_OF_RANGE)
                end = offset + (bodies[i] and 0xffffffffL)
            }
        }
    }
}
