package dev.cbomatic.analyzers.native

/** What a scan of read-only PT_LOAD ranges covered. [truncated]: the byte budget stopped it early. */
public data class ScanStats(val bytesScanned: Long, val strings: Long, val truncated: Boolean)

/**
 * Printable-string extraction from the read-only PT_LOAD ranges of an [ElfImage] (§5.6). Reused by the pin scan (P11b)
 * and the ELF material scan (P14b). A string is a run of bytes 0x20..0x7E of at least [minLength] characters; a run longer
 * than [maxLength] is cut into pieces. At most [maxBytes] range bytes are read (`elf-load-bytes-per-elf`, A.5): the rest
 * is skipped and the result says [ScanStats.truncated], as for material (owner decision P10).
 */
public object ElfStrings {
    /** A.16: fingerprints run on strings of at least 6 characters. */
    public const val MIN_LENGTH: Int = 6
    public const val MAX_LENGTH: Int = 4096
    private const val FIRST_PRINTABLE = 0x20
    private const val LAST_PRINTABLE = 0x7e

    /** The ranges cut to the first [maxBytes] bytes; the flag is true if anything was cut. */
    public fun budgeted(ranges: List<ByteRange>, maxBytes: Long): Pair<List<ByteRange>, Boolean> {
        var left = maxBytes
        val out = mutableListOf<ByteRange>()
        for (r in ranges) {
            if (left <= 0) return out to true
            val take = minOf(r.length, left)
            out += ByteRange(r.start, r.start + take)
            left -= take
            if (take < r.length) return out to true
        }
        return out to false
    }

    /** Calls [sink] with (file offset, text) for every string, in file order. */
    public fun scan(
        bytes: ByteArray,
        image: ElfImage,
        maxBytes: Long,
        minLength: Int = MIN_LENGTH,
        maxLength: Int = MAX_LENGTH,
        sink: (Long, String) -> Unit,
    ): ScanStats {
        val (ranges, truncated) = budgeted(image.readOnlyRanges, maxBytes)
        var count = 0L
        val sb = StringBuilder()
        var start = 0L
        fun emit() {
            sink(start, sb.toString())
            count++
            sb.setLength(0)
        }
        for (r in ranges) {
            sb.setLength(0)
            for (p in r.start.toInt() until r.end.toInt()) {
                val c = bytes[p].toInt() and 0xff
                if (c in FIRST_PRINTABLE..LAST_PRINTABLE) {
                    if (sb.isEmpty()) start = p.toLong()
                    sb.append(c.toChar())
                    if (sb.length == maxLength) emit()
                } else {
                    if (sb.length >= minLength) emit() else sb.setLength(0)
                }
            }
            if (sb.length >= minLength) emit()
        }
        return ScanStats(ranges.sumOf { it.length }, count, truncated)
    }

    /** File offsets of every occurrence of [needle] inside the budgeted read-only ranges (DER OID search). */
    public fun find(bytes: ByteArray, image: ElfImage, maxBytes: Long, needle: ByteArray): List<Long> {
        if (needle.isEmpty()) return emptyList()
        val out = mutableListOf<Long>()
        for (r in budgeted(image.readOnlyRanges, maxBytes).first) {
            val end = r.end.toInt() - needle.size
            var p = r.start.toInt()
            while (p <= end) {
                if (bytes[p] == needle[0] && needle.indices.all { bytes[p + it] == needle[it] }) out += p.toLong()
                p++
            }
        }
        return out
    }
}
