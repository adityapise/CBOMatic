package dev.cbomatic.analyzers.material

import dev.cbomatic.analyzers.cert.bc
import dev.cbomatic.api.Hashing
import dev.cbomatic.api.Limits
import dev.cbomatic.api.WorkCounter
import java.math.BigInteger
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo
import org.bouncycastle.asn1.pkcs.RSAPrivateKey
import org.bouncycastle.asn1.pkcs.RSAPublicKey
import org.bouncycastle.asn1.sec.ECPrivateKey
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.DSAParameter
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed448PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X448PrivateKeyParameters

/**
 * What may leave the analyzer about a private key (§5.5): its type, size and the SHA-256 of the DERIVED public key
 * (SubjectPublicKeyInfo DER), for EC also the OID of the named [curve]. [unsupported] is a fixed reason when a §4.7 key limit stopped the derivation.
 */
public data class PrivateKeyShape(val keyType: String, val size: Int?, val derivedSpkiSha256: String?, val unsupported: String? = null, val curve: String? = null)

/**
 * Derives the public key of a private key with Bouncy Castle's low-level ASN.1 and math classes (no JCA provider) and
 * returns only its [PrivateKeyShape]. The §4.7 limits apply before any arithmetic: RSA modulus and exponent caps,
 * EC on named curves only, DSA `p` held to the RSA modulus cap. Private values are never put into a string, an
 * exception or a log; callers clear their copy of the encoded key after the call.
 */
public object PrivateKeys {
    public const val ENCRYPTED: String = "encrypted"

    private const val ED25519_BITS = 256
    private const val ED448_BITS = 448

    /** PKCS#8 PrivateKeyInfo / OneAsymmetricKey. */
    public fun pkcs8(der: ByteArray, limits: Limits, nodes: WorkCounter): PrivateKeyShape? {
        val info = bc { PrivateKeyInfo.getInstance(ASN1Primitive.fromByteArray(der)) } ?: return null
        val alg = info.privateKeyAlgorithm
        val oid = alg.algorithm
        val inner = bc { info.privateKey.octets } ?: return null
        // Keys that are derived here must be well-formed DER inside; any other algorithm is reported by type only.
        val derived = oid in DERIVED
        if (derived && Der.walk(inner, nodes) != WalkStatus.OK) return null
        return when (oid) {
            PKCSObjectIdentifiers.rsaEncryption, PKCSObjectIdentifiers.id_RSASSA_PSS ->
                bc { RSAPrivateKey.getInstance(ASN1Primitive.fromByteArray(inner)) }?.let { rsa(it, alg, limits) }
            X9ObjectIdentifiers.id_ecPublicKey -> {
                val curve = alg.parameters as? ASN1ObjectIdentifier ?: return PrivateKeyShape("EC", null, null, EXPLICIT_EC)
                bc { ECPrivateKey.getInstance(ASN1Primitive.fromByteArray(inner)) }?.let { ec(it.key, curve) }
            }
            X9ObjectIdentifiers.id_dsa -> {
                val p = alg.parameters?.let { bc { DSAParameter.getInstance(it) } } ?: return PrivateKeyShape("DSA", null, null)
                val x = bc { ASN1Integer.getInstance(ASN1Primitive.fromByteArray(inner)).value } ?: return null
                dsa(p.p, p.q, p.g, x, limits)
            }
            in RAW_OCTET_KEYS -> edwards(oid, inner)
            else -> PrivateKeyShape(NAMES[oid.id] ?: oid.id, null, null).also { inner.fill(0) }
        }
    }

    /** PKCS#1 RSAPrivateKey (`RSA PRIVATE KEY`). */
    public fun pkcs1(der: ByteArray, limits: Limits): PrivateKeyShape? =
        bc { RSAPrivateKey.getInstance(ASN1Primitive.fromByteArray(der)) }?.let { rsa(it, AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, DERNull.INSTANCE), limits) }

    /** SEC1 ECPrivateKey (`EC PRIVATE KEY`); without the curve parameters nothing can be derived. */
    public fun sec1(der: ByteArray): PrivateKeyShape? {
        val k = bc { ECPrivateKey.getInstance(ASN1Primitive.fromByteArray(der)) } ?: return null
        val params = bc { k.parametersObject }
        val curve = when (params) {
            null -> return PrivateKeyShape("EC", null, null)
            is ASN1ObjectIdentifier -> params
            else -> return PrivateKeyShape("EC", null, null, EXPLICIT_EC)
        }
        return ec(k.key, curve)
    }

    /** OpenSSL `DSA PRIVATE KEY`: SEQUENCE { 0, p, q, g, y, x }. */
    public fun openSslDsa(der: ByteArray, limits: Limits): PrivateKeyShape? {
        val seq = bc { ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(der)) } ?: return null
        if (seq.size() != OPENSSL_DSA_FIELDS) return null
        val v = (0 until OPENSSL_DSA_FIELDS).map { i -> bc { ASN1Integer.getInstance(seq.getObjectAt(i)).value } ?: return null }
        return dsa(v[1], v[2], v[3], v[5], limits)
    }

    private fun rsa(k: RSAPrivateKey, alg: AlgorithmIdentifier, limits: Limits): PrivateKeyShape =
        rsaNumbers(k.modulus, k.publicExponent, alg, limits)

    /** An RSA private key known by its two public numbers (the private ones are not needed). */
    internal fun rsaNumbers(modulus: BigInteger, exponent: BigInteger, alg: AlgorithmIdentifier, limits: Limits): PrivateKeyShape {
        val bits = modulus.bitLength()
        if (bits > limits.maxRsaModulusBits) return PrivateKeyShape("RSA", null, null, "RSA modulus above ${limits.maxRsaModulusBits} bits")
        if (exponent.signum() <= 0 || exponent > BigInteger.valueOf(limits.maxRsaPublicExponent)) {
            return PrivateKeyShape("RSA", bits, null, "RSA public exponent out of range")
        }
        // The public key is in the private key structure: no arithmetic at all.
        val spki = SubjectPublicKeyInfo(alg, RSAPublicKey(modulus, exponent)).encoded
        return PrivateKeyShape("RSA", bits, Hashing.sha256Hex(spki))
    }

    private fun ec(d: BigInteger, curve: ASN1ObjectIdentifier): PrivateKeyShape {
        val params = ECNamedCurveTable.getByOID(curve) ?: return PrivateKeyShape("EC", null, null, "EC curve not known", curve.id)
        val size = params.curve.fieldSize
        if (d.signum() <= 0 || d >= params.n) return PrivateKeyShape("EC", size, null, "EC private value out of range", curve.id)
        val q = params.g.multiply(d).normalize().getEncoded(false)
        val spki = SubjectPublicKeyInfo(AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, curve), q).encoded
        return PrivateKeyShape("EC", size, Hashing.sha256Hex(spki), curve = curve.id)
    }

    private fun dsa(p: BigInteger, q: BigInteger, g: BigInteger, x: BigInteger, limits: Limits): PrivateKeyShape {
        val bits = p.bitLength()
        if (bits > limits.maxRsaModulusBits) return PrivateKeyShape("DSA", null, null, "DSA p above ${limits.maxRsaModulusBits} bits")
        if (p.signum() <= 0 || q.signum() <= 0 || g.signum() <= 0 || x.signum() <= 0 || x >= q || q >= p || g >= p) {
            return PrivateKeyShape("DSA", bits, null, "DSA values out of range")
        }
        val y = g.modPow(x, p)
        val spki = SubjectPublicKeyInfo(AlgorithmIdentifier(X9ObjectIdentifiers.id_dsa, DSAParameter(p, q, g)), ASN1Integer(y)).encoded
        return PrivateKeyShape("DSA", bits, Hashing.sha256Hex(spki))
    }

    /** RFC 8410 keys: the private key is an OCTET STRING inside the PKCS#8 OCTET STRING. */
    private fun edwards(oid: ASN1ObjectIdentifier, inner: ByteArray): PrivateKeyShape? {
        val seed = bc { ASN1OctetString.getInstance(ASN1Primitive.fromByteArray(inner)).octets } ?: return null
        val name = NAMES.getValue(oid.id)
        val pub: ByteArray = bc {
            when (oid) {
                EdECObjectIdentifiers.id_Ed25519 -> Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().encoded
                EdECObjectIdentifiers.id_Ed448 -> Ed448PrivateKeyParameters(seed, 0).generatePublicKey().encoded
                EdECObjectIdentifiers.id_X25519 -> X25519PrivateKeyParameters(seed, 0).generatePublicKey().encoded
                else -> X448PrivateKeyParameters(seed, 0).generatePublicKey().encoded
            }
        }.also { seed.fill(0) } ?: return PrivateKeyShape(name, null, null)
        val bits = if (oid == EdECObjectIdentifiers.id_Ed448 || oid == EdECObjectIdentifiers.id_X448) ED448_BITS else ED25519_BITS
        return PrivateKeyShape(name, bits, Hashing.sha256Hex(SubjectPublicKeyInfo(AlgorithmIdentifier(oid), pub).encoded))
    }

    private const val EXPLICIT_EC = "EC key with explicit parameters"
    private const val OPENSSL_DSA_FIELDS = 6

    private val RAW_OCTET_KEYS = setOf(
        EdECObjectIdentifiers.id_Ed25519, EdECObjectIdentifiers.id_Ed448, EdECObjectIdentifiers.id_X25519, EdECObjectIdentifiers.id_X448,
    )

    private val DERIVED = RAW_OCTET_KEYS + setOf(
        PKCSObjectIdentifiers.rsaEncryption, PKCSObjectIdentifiers.id_RSASSA_PSS, X9ObjectIdentifiers.id_ecPublicKey, X9ObjectIdentifiers.id_dsa,
    )

    /** Type names for keys whose public part is not derived here (FIPS 203/204/205 keys have several encodings). */
    private val NAMES = mapOf(
        EdECObjectIdentifiers.id_Ed25519.id to "Ed25519",
        EdECObjectIdentifiers.id_Ed448.id to "Ed448",
        EdECObjectIdentifiers.id_X25519.id to "X25519",
        EdECObjectIdentifiers.id_X448.id to "X448",
        "2.16.840.1.101.3.4.3.17" to "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" to "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" to "ML-DSA-87",
        "2.16.840.1.101.3.4.4.1" to "ML-KEM-512",
        "2.16.840.1.101.3.4.4.2" to "ML-KEM-768",
        "2.16.840.1.101.3.4.4.3" to "ML-KEM-1024",
        "1.2.840.113549.1.3.1" to "DH",
        "1.2.840.10046.2.1" to "DH",
    )
}
