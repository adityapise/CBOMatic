package dev.cbomatic.analyzers.signing

import dev.cbomatic.analyzers.cert.CertParsing
import dev.cbomatic.analyzers.cert.bc
import dev.cbomatic.api.Limits
import java.math.BigInteger
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.pkcs.RSAPublicKey
import org.bouncycastle.asn1.sec.SECNamedCurves
import org.bouncycastle.asn1.x509.Certificate
import org.bouncycastle.asn1.x509.DSAParameter
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers

/** Result of a key or certificate check against the §4.7 limits. */
public sealed interface KeyCheck {
    /** A key within limits: algorithm (`RSA`, `EC`, `DSA`, `Ed25519`, `ML-DSA-65`, or the OID), size in bits, curve name. */
    public data class Ok(val algorithm: String, val size: Int?, val curve: String?) : KeyCheck

    /** Refused before any verify; [reason] is a fixed text with numbers only (no input text). */
    public data class Unsupported(val reason: String) : KeyCheck
}

/**
 * §4.7 key limits, applied to every signer certificate and public key BEFORE apksig or any signature verification
 * runs: RSA modulus ≤ `maxRsaModulusBits` and exponent ≤ `maxRsaPublicExponent`; EC keys only on named curves
 * (explicit parameters → "unsupported key", no arithmetic); certificate size and extension count; strict TLV walk.
 * Only ASN.1 is parsed; no key object is built. DSA `p` is held to the RSA modulus limit (same arithmetic cost).
 */
public object KeyLimits {
    private const val ED25519 = "1.3.101.112"
    private const val ED448 = "1.3.101.113"

    /** An unknown algorithm or curve is named by its OID in an `ArgValue.Const`, which holds at most 4096 bytes. */
    private const val MAX_OID_CHARS = 4096
    private val ML_DSA = mapOf(
        "2.16.840.1.101.3.4.3.17" to "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" to "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" to "ML-DSA-87",
    )

    /** Certificate DER: size, TLV walk ([asn1Nodes]), extension count, then its public key. */
    public fun checkCertificate(der: ByteArray, limits: Limits, asn1Nodes: Long): KeyCheck {
        if (der.size > limits.maxCertBytes) return KeyCheck.Unsupported("unsupported key: certificate larger than ${limits.maxCertBytes} bytes")
        if (!CertParsing.wellFormed(der, asn1Nodes)) return KeyCheck.Unsupported("unsupported key: malformed certificate")
        val cert = bc { Certificate.getInstance(ASN1Primitive.fromByteArray(der)) } ?: return KeyCheck.Unsupported("unsupported key: malformed certificate")
        val extensions = cert.tbsCertificate.extensions?.extensionOIDs?.size ?: 0
        if (extensions > limits.maxCertExtensions) return KeyCheck.Unsupported("unsupported key: more than ${limits.maxCertExtensions} extensions")
        return checkSpki(cert.subjectPublicKeyInfo, limits)
    }

    /** Encoded SubjectPublicKeyInfo (the signer's `publicKey` field). */
    public fun checkSpki(spki: ByteArray, limits: Limits, asn1Nodes: Long): KeyCheck {
        if (!CertParsing.wellFormed(spki, asn1Nodes)) return KeyCheck.Unsupported("unsupported key: malformed public key")
        val info = bc { SubjectPublicKeyInfo.getInstance(ASN1Primitive.fromByteArray(spki)) }
            ?: return KeyCheck.Unsupported("unsupported key: malformed public key")
        return checkSpki(info, limits)
    }

    public fun checkSpki(info: SubjectPublicKeyInfo, limits: Limits): KeyCheck {
        val oid = info.algorithm.algorithm.id
        val params = info.algorithm.parameters
        if (oid.length > MAX_OID_CHARS || params is ASN1ObjectIdentifier && params.id.length > MAX_OID_CHARS) return malformed()
        return when (oid) {
            PKCSObjectIdentifiers.rsaEncryption.id, PKCSObjectIdentifiers.id_RSASSA_PSS.id -> {
                val k = bc { RSAPublicKey.getInstance(info.parsePublicKey()) } ?: return malformed()
                val bits = k.modulus.bitLength()
                when {
                    bits > limits.maxRsaModulusBits -> KeyCheck.Unsupported("unsupported key: RSA modulus $bits bits > ${limits.maxRsaModulusBits}")
                    k.publicExponent > BigInteger.valueOf(limits.maxRsaPublicExponent) || k.publicExponent.signum() <= 0 ->
                        KeyCheck.Unsupported("unsupported key: RSA public exponent out of range")
                    else -> KeyCheck.Ok("RSA", bits, null)
                }
            }
            X9ObjectIdentifiers.id_ecPublicKey.id -> {
                val curve = params as? ASN1ObjectIdentifier
                    ?: return KeyCheck.Unsupported("unsupported key: EC key with explicit parameters")
                val name = SECNamedCurves.getName(curve) ?: ECNamedCurveTable.getName(curve)
                val size = ECNamedCurveTable.getByOID(curve)?.curve?.fieldSize
                KeyCheck.Ok("EC", size, name ?: curve.id)
            }
            X9ObjectIdentifiers.id_dsa.id -> {
                val p = params?.let { bc { DSAParameter.getInstance(it) } }?.p
                val bits = p?.bitLength()
                if (bits != null && bits > limits.maxRsaModulusBits) {
                    KeyCheck.Unsupported("unsupported key: DSA p $bits bits > ${limits.maxRsaModulusBits}")
                } else {
                    KeyCheck.Ok("DSA", bits, null)
                }
            }
            ED25519 -> KeyCheck.Ok("Ed25519", 256, null)
            ED448 -> KeyCheck.Ok("Ed448", 448, null)
            in ML_DSA -> KeyCheck.Ok(ML_DSA.getValue(oid), null, null)
            else -> KeyCheck.Ok(oid, null, null)
        }
    }

    private fun malformed(): KeyCheck = KeyCheck.Unsupported("unsupported key: malformed public key")
}
