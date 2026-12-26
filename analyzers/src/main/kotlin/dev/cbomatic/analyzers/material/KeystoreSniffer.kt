package dev.cbomatic.analyzers.material

/** A keystore seen by its header: [type] is `JKS`, `JCEKS`, `PKCS12` or `BKS`; [possible] means header-only (LOW). */
public data class KeystoreHit(val type: String, val possible: Boolean)

/**
 * Keystore detection by structure only (§5.5): JKS `FEEDFEED`, JCEKS `CECECECE`, PKCS#12 by its ASN.1 `PFX` with
 * version 3, BKS/UBER by a header-only parse. Keystores are password-protected: their contents are never read, no
 * password is ever tried (not even an empty one) and no password found in the app is used.
 */
public object KeystoreSniffer {
    private const val MAGIC_JKS = 0xFEEDFEED.toInt()
    private const val MAGIC_JCEKS = 0xCECECECE.toInt()
    private const val PFX_VERSION = 3L
    private const val PKCS7_PREFIX_LEN = 8

    /** id-data 1.2.840.113549.1.7.1 and id-signedData …7.2, content bytes without the last arc. */
    private val PKCS7 = byteArrayOf(0x2a, 0x86.toByte(), 0x48, 0x86.toByte(), 0xf7.toByte(), 0x0d, 0x01, 0x07)
    private val PKCS7_ARCS = setOf<Byte>(1, 2)

    /**
     * BKS header: version (1 or 2), salt length, salt, iteration count. Bouncy Castle writes a 20-byte salt and
     * 1024 + (0..1023) iterations; other values count only when the file name says it is a keystore.
     */
    private const val BKS_SALT = 20
    private val BKS_ITERATIONS = 1024L..2047L
    private val NAMED_SALT = 1..64
    private val NAMED_ITERATIONS = 1L..1_000_000L
    private val KEYSTORE_EXTENSIONS = setOf("bks", "uber", "ubr", "keystore", "ks", "truststore", "jks", "jceks")

    public fun sniff(b: ByteArray, extension: String?): KeystoreHit? {
        if (b.size >= JKS_HEADER) {
            val magic = int(b, 0)
            val version = int(b, 4)
            if (magic == MAGIC_JKS && version in 1..2) return KeystoreHit("JKS", possible = false)
            if (magic == MAGIC_JCEKS && version == 2) return KeystoreHit("JCEKS", possible = false)
        }
        if (isPfx(b)) return KeystoreHit("PKCS12", possible = false)
        if (isBks(b, extension in KEYSTORE_EXTENSIONS)) return KeystoreHit("BKS", possible = true)
        return null
    }

    /** SEQUENCE { INTEGER 3, ContentInfo SEQUENCE { OID id-data | id-signedData, … }, [MacData] }. */
    public fun isPfx(b: ByteArray): Boolean {
        val top = Der.header(b, 0, b.size) ?: return false
        if (top.tag != Der.SEQUENCE || top.end != b.size) return false
        // Direct children only: the contents are never parsed, so no deeper walk is needed.
        val kids = Der.children(b, top)
        if (kids.size !in 2..3 || kids.last().end != top.end || Der.smallInt(b, kids[0]) != PFX_VERSION || kids[1].tag != Der.SEQUENCE) return false
        val oid = Der.children(b, kids[1]).firstOrNull() ?: return false
        return oid.tag == Der.OID && oid.length == PKCS7_PREFIX_LEN + 1 &&
            (0 until PKCS7_PREFIX_LEN).all { b[oid.valueStart + it] == PKCS7[it] } && b[oid.valueStart + PKCS7_PREFIX_LEN] in PKCS7_ARCS
    }

    private fun isBks(b: ByteArray, named: Boolean): Boolean {
        if (b.size < BKS_MIN) return false
        val version = int(b, 0)
        if (version != 1 && version != 2) return false
        val salt = int(b, 4)
        val saltOk = if (named) salt in NAMED_SALT else salt == BKS_SALT
        if (!saltOk || 8L + salt + 4 > b.size) return false
        val iterations = int(b, 8 + salt).toLong() and 0xffffffffL
        return if (named) iterations in NAMED_ITERATIONS else iterations in BKS_ITERATIONS
    }

    private fun int(b: ByteArray, at: Int): Int =
        (b[at].toInt() and 0xff shl 24) or (b[at + 1].toInt() and 0xff shl 16) or (b[at + 2].toInt() and 0xff shl 8) or (b[at + 3].toInt() and 0xff)

    private const val JKS_HEADER = 12
    private const val BKS_MIN = 16
}
