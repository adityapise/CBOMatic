package dev.cbomatic.analyzers.native

/** A broken ELF header or program-header table; [code] is a stable diagnostic code (§11.4). */
public class ElfMalformedException(public val code: String) : Exception(code)

/** One program header, as read; offsets and sizes are unsigned values that fit in a [Long]. */
public data class ElfSegment(val type: Int, val flags: Int, val offset: Long, val fileSize: Long) {
    val isLoad: Boolean get() = type == PT_LOAD

    /** Not writable: `.rodata` sits in an R segment (lld) or in the R+X segment (bfd, gold); P10 owner decision. */
    val isReadOnly: Boolean get() = flags and PF_W == 0

    public companion object {
        public const val PT_LOAD: Int = 1
        public const val PF_X: Int = 1
        public const val PF_W: Int = 2
        public const val PF_R: Int = 4
    }
}

/** A file byte range `[start, end)`. */
public data class ByteRange(val start: Long, val end: Long) {
    val length: Long get() = end - start
}

/**
 * The parts of an ELF file v0.1 reads: header fields, program headers and the read-only PT_LOAD byte ranges, merged and
 * clipped to the file. [problems] are diagnostic codes for segments that point past the end of the file.
 */
public data class ElfImage(
    val is64: Boolean,
    val littleEndian: Boolean,
    val type: Int,
    val machine: Int,
    val segments: List<ElfSegment>,
    val readOnlyRanges: List<ByteRange>,
    val problems: List<String>,
)

/**
 * Own ELF reader (§5.6, E6): ELF32/ELF64, little and big endian, **program headers only** (never section headers).
 * Every count and offset read from the file is checked against the file size before anything is allocated (§11.3).
 */
public object ElfReader {
    public const val NOT_ELF: String = "ELF-NOT-ELF"
    public const val HEADER_TRUNCATED: String = "ELF-HEADER-TRUNCATED"
    public const val BAD_IDENT: String = "ELF-BAD-IDENT"
    public const val PHDR_TRUNCATED: String = "ELF-PHDR-TRUNCATED"
    public const val PHENTSIZE: String = "ELF-BAD-PHENTSIZE"

    /** `e_phnum == PN_XNUM`: the real count is in section header 0, which v0.1 does not read. */
    public const val PHNUM_EXTENDED: String = "ELF-PHNUM-EXTENDED"
    public const val SEGMENT_TRUNCATED: String = "ELF-SEGMENT-TRUNCATED"

    private val MAGIC = byteArrayOf(0x7f, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte())
    private const val EHDR32 = 52
    private const val EHDR64 = 64
    private const val PHDR32 = 32
    private const val PHDR64 = 56
    private const val PN_XNUM = 0xffff
    private const val CLASS32 = 1
    private const val CLASS64 = 2
    private const val DATA_LE = 1
    private const val DATA_BE = 2

    /** True if [bytes] starts with the ELF magic. */
    public fun isElf(bytes: ByteArray): Boolean = bytes.size >= MAGIC.size && MAGIC.indices.all { bytes[it] == MAGIC[it] }

    public fun read(bytes: ByteArray): ElfImage {
        if (!isElf(bytes)) throw ElfMalformedException(NOT_ELF)
        if (bytes.size < EHDR32) throw ElfMalformedException(HEADER_TRUNCATED)
        val cls = bytes[4].toInt()
        val data = bytes[5].toInt()
        if (cls != CLASS32 && cls != CLASS64 || data != DATA_LE && data != DATA_BE) throw ElfMalformedException(BAD_IDENT)
        val is64 = cls == CLASS64
        if (is64 && bytes.size < EHDR64) throw ElfMalformedException(HEADER_TRUNCATED)
        val r = Reader(bytes, data == DATA_LE)
        val type = r.u16(16)
        val machine = r.u16(18)
        val phoff = if (is64) r.u64(32) else r.u32(28)
        val phentsize = r.u16(if (is64) 54 else 42)
        val phnum = r.u16(if (is64) 56 else 44)
        if (phnum == PN_XNUM) throw ElfMalformedException(PHNUM_EXTENDED)
        val segments = if (phnum == 0) {
            emptyList()
        } else {
            if (phentsize < (if (is64) PHDR64 else PHDR32)) throw ElfMalformedException(PHENTSIZE)
            // phnum <= 0xfffe and phentsize <= 0xffff: the product fits in a Long; phoff < 0 means above 2^63.
            if (phoff < 0 || phoff > bytes.size || phnum.toLong() * phentsize > bytes.size - phoff) throw ElfMalformedException(PHDR_TRUNCATED)
            List(phnum) { i -> segment(r, phoff + i.toLong() * phentsize, is64) }
        }
        val problems = sortedSetOf<String>()
        val ranges = segments.filter { it.isLoad && it.isReadOnly && it.fileSize != 0L }.mapNotNull { s ->
            val size = bytes.size.toLong()
            when {
                s.offset < 0 || s.offset >= size -> { problems += SEGMENT_TRUNCATED; null }
                s.fileSize < 0 || s.fileSize > size - s.offset -> { problems += SEGMENT_TRUNCATED; ByteRange(s.offset, size) }
                else -> ByteRange(s.offset, s.offset + s.fileSize)
            }
        }
        return ElfImage(is64, data == DATA_LE, type, machine, segments, merge(ranges), problems.toList())
    }

    private fun segment(r: Reader, at: Long, is64: Boolean): ElfSegment {
        val p = at.toInt()
        return if (is64) {
            ElfSegment(r.s32(p), r.s32(p + 4), r.u64(p + 8), r.u64(p + 32))
        } else {
            ElfSegment(r.s32(p), r.s32(p + 24), r.u32(p + 4), r.u32(p + 16))
        }
    }

    /** Sorted, overlapping or touching ranges joined, so no byte is scanned twice. */
    internal fun merge(ranges: List<ByteRange>): List<ByteRange> {
        val out = mutableListOf<ByteRange>()
        for (r in ranges.sortedWith(compareBy<ByteRange>({ it.start }, { it.end }))) {
            val last = out.lastOrNull()
            if (last != null && r.start <= last.end) out[out.size - 1] = ByteRange(last.start, maxOf(last.end, r.end)) else out += r
        }
        return out
    }

    /** Fixed-offset reads inside the bounds already checked; [u64] gives a negative value above 2^63. */
    private class Reader(private val b: ByteArray, private val le: Boolean) {
        fun u8(p: Int): Long = (b[p].toLong() and 0xff)

        fun u16(p: Int): Int = (if (le) u8(p) or (u8(p + 1) shl 8) else (u8(p) shl 8) or u8(p + 1)).toInt()

        fun u32(p: Int): Long = if (le) {
            u8(p) or (u8(p + 1) shl 8) or (u8(p + 2) shl 16) or (u8(p + 3) shl 24)
        } else {
            (u8(p) shl 24) or (u8(p + 1) shl 16) or (u8(p + 2) shl 8) or u8(p + 3)
        }

        fun s32(p: Int): Int = u32(p).toInt()

        fun u64(p: Int): Long = if (le) u32(p) or (u32(p + 4) shl 32) else (u32(p) shl 32) or u32(p + 4)
    }
}
