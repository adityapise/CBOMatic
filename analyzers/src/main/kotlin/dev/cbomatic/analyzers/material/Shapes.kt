package dev.cbomatic.analyzers.material

/** What a top-level DER SEQUENCE looks like, from its direct children only (no allocation). */
public enum class Shape { CERT, SPKI, PKCS8, ENCRYPTED_PKCS8, PKCS1_PRIVATE, SEC1, DSA_PRIVATE, RSA_PUBLIC, OTHER }

/**
 * Strict structural sniffing of DER material (§5.5): a shape is named only when every direct child has the expected
 * tag and the children fill the SEQUENCE exactly. The full TLV walk and Bouncy Castle decoding come afterwards.
 */
public object Shapes {
    private const val CONTEXT_0 = 0xA0
    private const val CONTEXT_1 = 0xA1
    private const val CONTEXT_PRIMITIVE_1 = 0x81
    private const val PKCS1_MIN_FIELDS = 9
    private const val DSA_FIELDS = 6
    private const val RSA_MIN_MODULUS_BYTES = 64
    private const val RSA_MAX_EXPONENT_BYTES = 5

    public fun of(b: ByteArray, top: Tlv): Shape {
        if (top.tag != Der.SEQUENCE) return Shape.OTHER
        val k = Der.children(b, top)
        if (k.isEmpty() || k.last().end != top.end) return Shape.OTHER
        val tags = k.map { it.tag }
        // Only the first child is read: the check stays O(1) however many children the SEQUENCE claims.
        fun startsWithOid(t: Tlv) = t.tag == Der.SEQUENCE && t.end > t.valueStart && Der.header(b, t.valueStart, t.end)?.tag == Der.OID
        return when {
            k.size == 3 && tags == listOf(Der.SEQUENCE, Der.SEQUENCE, Der.BIT_STRING) -> Shape.CERT
            k.size == 2 && tags[1] == Der.BIT_STRING && startsWithOid(k[0]) -> Shape.SPKI
            k.size == 2 && tags[1] == Der.OCTET_STRING && startsWithOid(k[0]) -> Shape.ENCRYPTED_PKCS8
            k.size in 3..5 && Der.smallInt(b, k[0]) in 0L..1L && startsWithOid(k[1]) && tags[2] == Der.OCTET_STRING &&
                tags.drop(3).all { it == CONTEXT_0 || it == CONTEXT_PRIMITIVE_1 || it == CONTEXT_1 } -> Shape.PKCS8
            k.size in 2..4 && Der.smallInt(b, k[0]) == 1L && tags[1] == Der.OCTET_STRING &&
                tags.drop(2).all { it == CONTEXT_0 || it == CONTEXT_1 } -> Shape.SEC1
            k.size >= PKCS1_MIN_FIELDS && tags.all { it == Der.INTEGER } && Der.smallInt(b, k[0]) in 0L..1L -> Shape.PKCS1_PRIVATE
            k.size == DSA_FIELDS && tags.all { it == Der.INTEGER } && Der.smallInt(b, k[0]) == 0L -> Shape.DSA_PRIVATE
            k.size == 2 && tags.all { it == Der.INTEGER } && k[0].length >= RSA_MIN_MODULUS_BYTES && k[1].length <= RSA_MAX_EXPONENT_BYTES -> Shape.RSA_PUBLIC
            else -> Shape.OTHER
        }
    }
}
