package dev.cbomatic.analyzers.material

import dev.cbomatic.analyzers.cert.bc
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers

/**
 * A header of a classical public key with no key behind it must not count as a key (§5.5, C13). RFC 8410 keys are 12
 * fixed DER bytes and then raw bytes, so only the surroundings tell; an EC key must be a point on its curve. Only
 * SubjectPublicKeyInfo is judged here: certificates, private keys and pins do not come through.
 */
internal object ClassicKeyChecks {
    /** An RFC 8410 header up to the BIT STRING's unused-bits byte, and the length of the key behind it. */
    private class Raw(hex: String, val keyBytes: Int) {
        val header = ByteArray(hex.length / 2) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    }

    private val RAW = listOf(
        Raw("302a300506032b656e032100", 32), // X25519
        Raw("3042300506032b656f033900", 56), // X448
        Raw("302a300506032b6570032100", 32), // Ed25519
        Raw("3043300506032b6571033a00", 57), // Ed448
    )

    private const val HEADER_BYTES = 12

    /** The longest of these objects (Ed448) is 69 bytes. */
    private const val FARTHEST = 68

    /** As in [PqcKeyHeaders]: never in a real key. For a 32-byte key this is the all-zero key. */
    private const val ZERO_RUN = 32

    /** The largest named curve has 571 bits: an uncompressed point of 145 bytes. */
    private const val MAX_POINT_BYTES = 145
    private const val MAX_CURVE_OID_BYTES = 32

    /**
     * True when `b[start, end)` starts with an RFC 8410 header and no key is behind it: another such header starts
     * within the key bytes, or one before [start] is too close to have its own key in front (43 bytes or fewer for
     * X25519 and Ed25519, so real keys back to back or padded in a table stay), or the key bytes hold [ZERO_RUN] zero
     * bytes in a row. A real key that close behind a bare header is lost; random data shows a header there about once
     * in 2^89.
     */
    fun noKey(b: ByteArray, start: Int, end: Int): Boolean {
        val raw = rawAt(b, start) ?: return false
        val key = start + HEADER_BYTES
        val keyEnd = minOf(end, key + raw.keyBytes)
        return (key until keyEnd).any { rawAt(b, it) != null } ||
            (HEADER_BYTES..FARTHEST).any { back -> rawAt(b, start - back)?.let { back < HEADER_BYTES + it.keyBytes } == true } ||
            hasZeroRun(b, key, keyEnd)
    }

    private fun hasZeroRun(b: ByteArray, from: Int, to: Int): Boolean {
        var run = 0
        for (i in from until to) {
            run = if (b[i] == 0.toByte()) run + 1 else 0
            if (run == ZERO_RUN) return true
        }
        return false
    }

    private fun rawAt(b: ByteArray, at: Int): Raw? {
        if (at < 0 || at + HEADER_BYTES > b.size || b[at] != 0x30.toByte()) return null
        return RAW.firstOrNull { r -> r.header.indices.all { b[at + it] == r.header[it] } }
    }

    /**
     * True when the SubjectPublicKeyInfo at [start] is an EC key on a curve known by name and its BIT STRING is not a
     * point of that curve (compressed or not; the point at infinity is no key). Anything else, explicit parameters and
     * unknown curves included, is false. The one curve operation is bounded by the point length check before it.
     */
    fun offCurve(b: ByteArray, start: Int = 0, end: Int = b.size): Boolean {
        val top = Der.header(b, start, end) ?: return false
        val alg = Der.header(b, top.valueStart, top.end)?.takeIf { it.tag == Der.SEQUENCE } ?: return false
        val oid = Der.header(b, alg.valueStart, alg.end)?.takeIf { it.tag == Der.OID } ?: return false
        if (oid(b, oid) != X9ObjectIdentifiers.id_ecPublicKey) return false
        val curveOid = Der.header(b, oid.end, alg.end)?.takeIf { it.tag == Der.OID && it.length <= MAX_CURVE_OID_BYTES } ?: return false
        val curve = oid(b, curveOid)?.let { bc { ECNamedCurveTable.getByOID(it) } }?.curve ?: return false
        val bits = Der.header(b, alg.end, top.end)?.takeIf { it.tag == Der.BIT_STRING } ?: return false
        // The first content byte is the count of unused bits.
        if (bits.length !in 2..MAX_POINT_BYTES + 1) return true
        return bc { !curve.decodePoint(b.copyOfRange(bits.valueStart + 1, bits.end)).isInfinity } != true
    }

    private fun oid(b: ByteArray, t: Tlv): ASN1ObjectIdentifier? =
        bc { ASN1ObjectIdentifier.getInstance(b.copyOfRange(t.start, t.end)) }
}
