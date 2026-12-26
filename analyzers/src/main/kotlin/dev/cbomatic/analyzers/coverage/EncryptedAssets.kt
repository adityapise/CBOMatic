package dev.cbomatic.analyzers.coverage

import dev.cbomatic.api.EntryRef
import kotlin.math.ln

/**
 * `HIGH-ENTROPY-ASSET` (A.15, Appendix I #8): an entry under `assets/` or `res/raw/` larger than the size threshold,
 * whose first bytes match no magic of the union list and whose Shannon entropy over the first window is at or above the
 * threshold. A note only; the engine counts it as code when a protector or dynamic-loading signal is present.
 */
public object EncryptedAssets {
    private val FOLDERS = listOf("assets/", "res/raw/")
    private const val DEX_SUFFIX = ".dex"
    private const val BYTE_VALUES = 256
    private const val BYTE_MASK = 0xff

    /** Size and folder test, before any byte is read; `.dex` files are DEX (off-chain), not assets. */
    public fun isCandidate(e: EntryRef, minBytes: Long): Boolean =
        e.size > minBytes && FOLDERS.any { e.path.startsWith(it) } && !e.path.endsWith(DEX_SUFFIX, ignoreCase = true)

    /** True when [prefix] (the first bytes, up to the window) is high-entropy and carries no known magic. */
    public fun isHighEntropy(prefix: ByteArray, bits: Double): Boolean = !Magic.known(prefix) && entropy(prefix) >= bits

    /** Shannon entropy in bits per byte. */
    public fun entropy(b: ByteArray): Double {
        if (b.isEmpty()) return 0.0
        val counts = IntArray(BYTE_VALUES)
        b.forEach { counts[it.toInt() and BYTE_MASK]++ }
        val n = b.size.toDouble()
        return -counts.filter { it > 0 }.sumOf { c -> val p = c / n; p * ln(p) } / ln(2.0)
    }

    /** The A.15 / Appendix I #8 union of file magics (media, archives, fonts, documents, models, databases). */
    public object Magic {
        private val AT_ZERO: List<ByteArray> = listOf(
            bytes(0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A), // PNG
            bytes(0xFF, 0xD8, 0xFF), // JPEG
            ascii("RIFF"), // WebP and other RIFF
            ascii("GIF8"), // GIF87a / GIF89a
            ascii("OggS"),
            ascii("ID3"), // MP3 with ID3 tag
            bytes(0x50, 0x4B, 0x03, 0x04), bytes(0x50, 0x4B, 0x05, 0x06), bytes(0x50, 0x4B, 0x07, 0x08), // ZIP
            bytes(0x1F, 0x8B), // gzip
            bytes(0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00), // xz
            ascii("BZh"), // bzip2
            bytes(0x28, 0xB5, 0x2F, 0xFD), // zstd
            bytes(0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C), // 7z
            bytes(0xCE, 0xB2, 0xCF, 0x81), // Brotli framing format
            bytes(0x00, 0x01, 0x00, 0x00), ascii("OTTO"), ascii("true"), ascii("ttcf"), ascii("wOFF"), ascii("wOF2"), // fonts
            ascii("%PDF"),
            ascii("SQLite format 3") + byteArrayOf(0),
        )

        /** At offset 4: ISO-BMFF (`ftyp`: MP4, HEIF, AVIF) and TFLite (`TFL3`, a FlatBuffers identifier). */
        private val AT_FOUR: List<ByteArray> = listOf(ascii("ftyp"), ascii("TFL3"))

        private const val MP3_SYNC = 0xFF
        private const val MP3_SYNC_MASK = 0xE0
        private const val FB_ID_OFFSET = 4
        private const val FB_ID_END = 8
        private const val U32_ALIGN = 4

        public fun known(b: ByteArray): Boolean =
            AT_ZERO.any { at(b, 0, it) } || AT_FOUR.any { at(b, FB_ID_OFFSET, it) } || mp3Frame(b) || flatBuffers(b)

        /** MPEG audio frame sync (11 set bits) without an ID3 tag. */
        private fun mp3Frame(b: ByteArray): Boolean =
            b.size >= 2 && (b[0].toInt() and BYTE_MASK) == MP3_SYNC && (b[1].toInt() and MP3_SYNC_MASK) == MP3_SYNC_MASK

        /**
         * FlatBuffers with a file identifier: a little-endian u32 root offset that is 4-aligned and inside the bytes read,
         * followed by four ASCII letters or digits (the identifier). FlatBuffers without an identifier have no magic.
         */
        private fun flatBuffers(b: ByteArray): Boolean {
            if (b.size < FB_ID_END) return false
            val root = (0 until U32_ALIGN).fold(0L) { acc, i -> acc or ((b[i].toLong() and BYTE_MASK.toLong()) shl (8 * i)) }
            val id = (FB_ID_OFFSET until FB_ID_END).all { i -> b[i].toInt().toChar().let { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' } }
            return id && root >= FB_ID_END && root < b.size && root % U32_ALIGN == 0L
        }

        private fun at(b: ByteArray, off: Int, m: ByteArray): Boolean = b.size >= off + m.size && m.indices.all { b[off + it] == m[it] }

        private fun bytes(vararg v: Int): ByteArray = ByteArray(v.size) { v[it].toByte() }

        private fun ascii(s: String): ByteArray = s.toByteArray(Charsets.US_ASCII)
    }
}
