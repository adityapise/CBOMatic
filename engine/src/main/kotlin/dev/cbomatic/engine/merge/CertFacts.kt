package dev.cbomatic.engine.merge

import dev.cbomatic.api.CaRole
import dev.cbomatic.api.CertDetails
import dev.cbomatic.api.Hashing
import dev.cbomatic.api.Hashing.toHex
import java.io.IOException
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.pkcs.RSAPublicKey
import org.bouncycastle.asn1.pkcs.RSASSAPSSparams
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x500.style.IETFUtils
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Certificate
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers

/**
 * A public key's algorithm as the normaliser reads it: [algorithm] is a JCA name (`RSA`, `EC`, `DSA`, `Ed25519`,
 * `X25519`, `ML-DSA-65`) or the dotted OID; [size] in bits (RSA, DSA), [curve] the named-curve OID or name (EC).
 */
public data class KeyFacts(val algorithm: String, val size: Int?, val curve: String?, val spkiSha256: String)

/** The certificate fields the merger needs: [details] as P14a defines them, plus the subject CN and the public key. */
public data class CertFacts(val details: CertDetails, val subjectCn: String?, val key: KeyFacts?, val debugSigner: Boolean)

/**
 * Reads certificates and public keys for the merger (P16a). The analyzers already checked every certificate and key
 * against the §4.7 limits before emitting it; this reader only uses Bouncy Castle's low-level ASN.1 classes (never a JCA
 * provider), keeps no parser text, and returns null on anything malformed. It is in `:engine` because `:engine` cannot
 * use the `:analyzers` parser (A.13 module rules); names follow that parser so identities agree.
 */
public object CertReader {
    /** Larger inputs are not read here (the analyzers' `max-cert-bytes` limit is lower). */
    private const val MAX_BYTES = 1 shl 20

    /** An algorithm name or OID becomes an `ArgValue.Const` (at most 4096 bytes); an encoded OID can be longer as text. */
    private const val MAX_NAME_CHARS = 4096

    public fun certificate(der: ByteArray, parsed: CertDetails? = null): CertFacts? {
        if (der.size > MAX_BYTES) return null
        val cert = bc { Certificate.getInstance(ASN1Primitive.fromByteArray(der)) } ?: return null
        val selfIssued = bc { cert.subject.encoded.contentEquals(cert.issuer.encoded) } ?: false
        val details = parsed ?: run {
            val ca = cert.tbsCertificate.extensions?.getExtension(Extension.basicConstraints)?.let { e -> bc { BasicConstraints.getInstance(e.parsedValue) } }
            val caRole = when {
                ca?.isCA == true && selfIssued -> CaRole.ROOT
                ca?.isCA == true -> CaRole.INTERMEDIATE
                ca != null || !selfIssued -> CaRole.LEAF
                else -> CaRole.UNKNOWN
            }
            val spki = bc { cert.subjectPublicKeyInfo.encoded } ?: return null
            CertDetails(
                sha256 = Hashing.sha256Hex(der),
                serialHex = cert.serialNumber.value.toByteArray().toHex(),
                subject = rfc4514(cert.subject) ?: return null,
                issuer = rfc4514(cert.issuer) ?: return null,
                notBefore = bc { cert.startDate.date.toInstant() } ?: return null,
                notAfter = bc { cert.endDate.date.toInstant() } ?: return null,
                signatureAlgorithm = signatureName(cert.signatureAlgorithm).takeIf { it.length <= MAX_NAME_CHARS } ?: return null,
                spkiSha256 = Hashing.sha256Hex(spki),
                caRole = caRole,
                selfIssued = selfIssued,
                extensions = emptyList(),
            )
        }
        val key = bc { cert.subjectPublicKeyInfo }?.let { key(it) }
        return CertFacts(details, cn(cert.subject), key, debug(cert.subject))
    }

    /** A DER SubjectPublicKeyInfo. */
    public fun publicKey(spki: ByteArray): KeyFacts? {
        if (spki.size > MAX_BYTES) return null
        val info = bc { SubjectPublicKeyInfo.getInstance(ASN1Primitive.fromByteArray(spki)) } ?: return null
        return key(info)
    }

    private fun key(info: SubjectPublicKeyInfo): KeyFacts? {
        val sha = bc { Hashing.sha256Hex(info.encoded) } ?: return null
        val oid = info.algorithm.algorithm.id
        if (oid.length > MAX_NAME_CHARS) return null
        return when (oid) {
            PKCSObjectIdentifiers.rsaEncryption.id, PKCSObjectIdentifiers.id_RSASSA_PSS.id -> {
                val bits = bc { RSAPublicKey.getInstance(info.parsePublicKey()).modulus.bitLength() }
                KeyFacts(RSA, bits, null, sha)
            }
            X9ObjectIdentifiers.id_ecPublicKey.id -> {
                val curve = bc { ASN1ObjectIdentifier.getInstance(info.algorithm.parameters).id }?.takeIf { it.length <= MAX_NAME_CHARS }
                KeyFacts(EC, null, curve, sha)
            }
            X9ObjectIdentifiers.id_dsa.id -> {
                val p = bc { (ASN1Sequence.getInstance(info.algorithm.parameters).getObjectAt(0) as ASN1Integer).value.bitLength() }
                KeyFacts(DSA, p, null, sha)
            }
            else -> KeyFacts(KEY_OIDS[oid] ?: oid, null, null, sha)
        }
    }

    /** JCA-style name of a signature AlgorithmIdentifier (the `:analyzers` table); the dotted OID otherwise. */
    public fun signatureName(alg: AlgorithmIdentifier): String {
        val oid = alg.algorithm.id
        if (oid == PKCSObjectIdentifiers.id_RSASSA_PSS.id) {
            val digest = alg.parameters?.let { p -> bc { RSASSAPSSparams.getInstance(p).hashAlgorithm.algorithm.id } }
            return DIGESTS[digest ?: SHA1]?.let { "${it}withRSA/PSS" } ?: "RSASSA-PSS"
        }
        return SIGNATURES[oid] ?: oid
    }

    private fun cn(name: X500Name): String? = bc { name.getRDNs(BCStyle.CN).firstOrNull()?.first?.value?.let { IETFUtils.valueToString(it) } }

    /** §5.4: subject `C=US, O=Android, CN=Android Debug`, RDN order ignored. */
    private fun debug(name: X500Name): Boolean = bc {
        val atvs = name.rdNs.flatMap { it.typesAndValues.toList() }.map { it.type.id to IETFUtils.valueToString(it.value) }.toSet()
        atvs == DEBUG_SUBJECT
    } ?: false

    private fun rfc4514(name: X500Name): String? = bc {
        name.rdNs.reversed().joinToString(",") { rdn ->
            rdn.typesAndValues.joinToString("+") { atv -> "${RFC4514_NAMES[atv.type.id] ?: atv.type.id}=${IETFUtils.valueToString(atv.value)}" }
        }
    }

    /** Bouncy Castle's low-level classes signal bad input with these; their messages are never kept. */
    private inline fun <T> bc(block: () -> T): T? = try {
        block()
    } catch (_: IOException) {
        null
    } catch (_: IllegalArgumentException) {
        null
    } catch (_: IllegalStateException) {
        null
    } catch (_: ClassCastException) {
        null
    } catch (_: IndexOutOfBoundsException) {
        null
    }

    private const val RSA = "RSA"
    private const val EC = "EC"
    private const val DSA = "DSA"
    private const val SHA1 = "1.3.14.3.2.26"

    private val DEBUG_SUBJECT = setOf(BCStyle.C.id to "US", BCStyle.O.id to "Android", BCStyle.CN.id to "Android Debug")

    private val KEY_OIDS = mapOf(
        "1.3.101.110" to "X25519",
        "1.3.101.111" to "X448",
        "1.3.101.112" to "Ed25519",
        "1.3.101.113" to "Ed448",
        "2.16.840.1.101.3.4.3.17" to "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" to "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" to "ML-DSA-87",
        "2.16.840.1.101.3.4.4.1" to "ML-KEM-512",
        "2.16.840.1.101.3.4.4.2" to "ML-KEM-768",
        "2.16.840.1.101.3.4.4.3" to "ML-KEM-1024",
    )

    private val DIGESTS = mapOf(
        SHA1 to "SHA1",
        "2.16.840.1.101.3.4.2.4" to "SHA224",
        "2.16.840.1.101.3.4.2.1" to "SHA256",
        "2.16.840.1.101.3.4.2.2" to "SHA384",
        "2.16.840.1.101.3.4.2.3" to "SHA512",
    )

    private val SIGNATURES = mapOf(
        "1.2.840.113549.1.1.2" to "MD2withRSA",
        "1.2.840.113549.1.1.4" to "MD5withRSA",
        "1.2.840.113549.1.1.5" to "SHA1withRSA",
        "1.2.840.113549.1.1.14" to "SHA224withRSA",
        "1.2.840.113549.1.1.11" to "SHA256withRSA",
        "1.2.840.113549.1.1.12" to "SHA384withRSA",
        "1.2.840.113549.1.1.13" to "SHA512withRSA",
        "1.2.840.10045.4.1" to "SHA1withECDSA",
        "1.2.840.10045.4.3.1" to "SHA224withECDSA",
        "1.2.840.10045.4.3.2" to "SHA256withECDSA",
        "1.2.840.10045.4.3.3" to "SHA384withECDSA",
        "1.2.840.10045.4.3.4" to "SHA512withECDSA",
        "1.2.840.10040.4.3" to "SHA1withDSA",
        "2.16.840.1.101.3.4.3.1" to "SHA224withDSA",
        "2.16.840.1.101.3.4.3.2" to "SHA256withDSA",
        "1.3.101.112" to "Ed25519",
        "1.3.101.113" to "Ed448",
        "2.16.840.1.101.3.4.3.17" to "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" to "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" to "ML-DSA-87",
    )

    private val RFC4514_NAMES = mapOf(
        BCStyle.CN.id to "CN",
        BCStyle.L.id to "L",
        BCStyle.ST.id to "ST",
        BCStyle.O.id to "O",
        BCStyle.OU.id to "OU",
        BCStyle.C.id to "C",
        BCStyle.STREET.id to "STREET",
        BCStyle.DC.id to "DC",
        BCStyle.UID.id to "UID",
    )
}
