package dev.cbomatic.fixtures

import java.io.ByteArrayOutputStream

/**
 * APK Signing Blocks with chosen ids (A.18, M0-06): unknown ids, verity padding, dependency info, v2/v3-format signer
 * lists (v3.2 `0x70e1c89f` hybrid pairs and range mismatches, v3.1 signers with the hybrid attributes), spliced in
 * front of a zip's central directory. Signatures and digests are filler bytes: only the structure is real.
 */
object SigningBlockBuilder {
    const val V2: Int = 0x7109871a
    const val V3: Int = 0xf05368c0.toInt()
    const val V31: Int = 0x1b93ad61
    const val V32: Int = 0x70e1c89f
    const val VERITY_PADDING: Int = 0x42726577
    const val DEPENDENCY_INFO: Int = 0x504b4453
    const val SOURCE_STAMP_V2: Int = 0x6dff800d
    const val HYBRID_MIN_SDK: Int = 0xbf940529.toInt()
    const val HYBRID_MAX_SDK: Int = 0x9f06b79c.toInt()
    const val PROOF_OF_ROTATION: Int = 0x3ba06f8c
    const val RSA_PKCS1_SHA256: Int = 0x0103
    const val ECDSA_SHA256: Int = 0x0201
    const val ML_DSA: Int = 0x0501
    val MAGIC: ByteArray = "APK Sig Block 42".toByteArray(Charsets.US_ASCII)

    /** One signer; v3 format (with SDK range) when [minSdk] is set, else v2. */
    fun signer(
        certs: List<ByteArray>,
        publicKey: ByteArray,
        algs: List<Int>,
        minSdk: Int? = null,
        maxSdk: Int? = null,
        attrs: List<Pair<Int, ByteArray>> = emptyList(),
    ): ByteArray {
        val digests = seq(algs.map { cat(u32(it), lp(ByteArray(32))) })
        val signed = cat(
            lp(digests),
            lp(seq(certs)),
            if (minSdk != null) cat(u32(minSdk), u32(checkNotNull(maxSdk))) else ByteArray(0),
            lp(seq(attrs.map { (id, v) -> cat(u32(id), v) })),
        )
        val sigs = seq(algs.map { cat(u32(it), lp(ByteArray(64) { 7 })) })
        return cat(lp(signed), if (minSdk != null) cat(u32(minSdk), u32(checkNotNull(maxSdk))) else ByteArray(0), lp(sigs), lp(publicKey))
    }

    /** A scheme block value: the length-prefixed list of signers. */
    fun schemeValue(signers: List<ByteArray>): ByteArray = lp(seq(signers))

    /** Proof-of-rotation attribute value: version 1, one node per certificate (oldest first). */
    fun lineage(certs: List<ByteArray>): ByteArray =
        cat(u32(1), *certs.map { c -> lp(cat(lp(cat(lp(c), u32(RSA_PKCS1_SHA256))), u32(0), u32(RSA_PKCS1_SHA256), lp(ByteArray(16)))) }.toTypedArray())

    /** A little-endian int attribute value (hybrid min/max SDK). */
    fun intValue(v: Int): ByteArray = u32(v)

    /** The block: u64 size, pairs (u64 len, u32 id, value), u64 size, magic. */
    fun block(pairs: List<Pair<Int, ByteArray>>): ByteArray {
        val body = cat(*pairs.map { (id, v) -> cat(u64(v.size + 4L), u32(id), v) }.toTypedArray())
        val size = body.size + 8L + MAGIC.size
        return cat(u64(size), body, u64(size), MAGIC)
    }

    /** [zip] with [block] inserted before the central directory; the EOCD's CD offset is moved (no comment assumed). */
    fun insert(zip: ByteArray, block: ByteArray): ByteArray {
        val eocd = zip.size - 22
        require(le32(zip, eocd) == 0x06054b50) { "zip with an EOCD comment" }
        val cd = le32(zip, eocd + 16)
        val out = cat(zip.copyOfRange(0, cd), block, zip.copyOfRange(cd, zip.size))
        val newCd = cd + block.size
        val at = out.size - 22 + 16
        for (i in 0 until 4) out[at + i] = (newCd ushr (8 * i)).toByte()
        return out
    }

    fun u32(v: Int): ByteArray = ByteArray(4) { (v ushr (8 * it)).toByte() }

    fun u64(v: Long): ByteArray = ByteArray(8) { (v ushr (8 * it)).toByte() }

    fun lp(b: ByteArray): ByteArray = cat(u32(b.size), b)

    private fun seq(items: List<ByteArray>): ByteArray = cat(*items.map(::lp).toTypedArray())

    fun cat(vararg parts: ByteArray): ByteArray = ByteArrayOutputStream().also { o -> parts.forEach(o::write) }.toByteArray()

    private fun le32(b: ByteArray, at: Int): Int =
        (b[at].toInt() and 0xff) or ((b[at + 1].toInt() and 0xff) shl 8) or ((b[at + 2].toInt() and 0xff) shl 16) or ((b[at + 3].toInt() and 0xff) shl 24)
}
