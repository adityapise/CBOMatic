package dev.cbomatic.analyzers.material

/**
 * An ML-DSA or ML-KEM public key is 22 fixed DER bytes and then raw key bytes, so any bytes of the right length parse
 * as one. OpenSSL keeps the six headers next to each other in its library, with no key behind them (§5.5, C11).
 */
internal object PqcKeyHeaders {
    /** SubjectPublicKeyInfo up to the BIT STRING's unused-bits byte: ML-DSA-44/65/87, ML-KEM-512/768/1024. */
    private val HEADERS: List<ByteArray> = listOf(
        "30820532300b06096086480165030403110382052100",
        "308207b2300b0609608648016503040312038207a100",
        "30820a32300b060960864801650304031303820a2100",
        "30820332300b06096086480165030404010382032100",
        "308204b2300b0609608648016503040402038204a100",
        "30820632300b06096086480165030404030382062100",
    ).map { hex -> ByteArray(hex.length / 2) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() } }

    private const val HEADER_BYTES = 22

    /** Compilers may pad the entries of a table, so the header before is sought this far back. */
    private const val NEAR = 64

    /** A run this long never occurs in a real key: both key encodings are close to uniformly random. */
    private const val ZERO_RUN = 32

    /**
     * True when `b[start, end)` starts with one of the headers and no key is behind it: a header starts within the key
     * bytes or at most [NEAR] bytes before [start], or the key bytes hold [ZERO_RUN] zero bytes in a row. A real key
     * right behind a header table is lost: it looks like one more entry of the table.
     */
    fun noKey(b: ByteArray, start: Int, end: Int): Boolean {
        if (!headerAt(b, start)) return false
        val key = start + HEADER_BYTES
        return (key until end).any { headerAt(b, it) } ||
            (start - NEAR..start - HEADER_BYTES).any { headerAt(b, it) } || hasZeroRun(b, key, end)
    }

    private fun headerAt(b: ByteArray, at: Int): Boolean =
        at >= 0 && at + HEADER_BYTES <= b.size && HEADERS.any { h -> h.indices.all { b[at + it] == h[it] } }

    private fun hasZeroRun(b: ByteArray, from: Int, to: Int): Boolean {
        var run = 0
        for (i in from until to) {
            run = if (b[i] == 0.toByte()) run + 1 else 0
            if (run == ZERO_RUN) return true
        }
        return false
    }
}
