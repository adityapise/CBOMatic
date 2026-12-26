package dev.cbomatic.analyzers.cert

import dev.cbomatic.analyzers.material.Der
import dev.cbomatic.analyzers.material.WalkStatus
import dev.cbomatic.analyzers.signing.KeyCheck
import dev.cbomatic.analyzers.signing.KeyLimits
import dev.cbomatic.api.CaRole
import dev.cbomatic.api.CertDetails
import dev.cbomatic.api.CertExtension
import dev.cbomatic.api.Hashing
import dev.cbomatic.api.Hashing.toHex
import dev.cbomatic.api.Limits
import dev.cbomatic.api.WorkCounter
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.pkcs.RSASSAPSSparams
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x500.style.IETFUtils
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Certificate
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage

/** A certificate that passed every §4.7 check. [key] is the result of the key limits on its public key. */
public class ParsedCertificate(public val der: ByteArray, public val details: CertDetails, public val spki: ByteArray, public val key: KeyCheck)

/** Result of [CertificateParser.parse]: a certificate, or a stable code (no parser text, §11.4). */
public sealed interface CertParse {
    public class Ok(public val cert: ParsedCertificate) : CertParse

    public class Rejected(public val code: String) : CertParse
}

/**
 * Full certificate parse within the §4.7 limits (P14a; reusable by P14b): size ≤ `max-cert-bytes` before anything else,
 * a strict TLV walk (depth 64, ASN.1 node budget per object), then Bouncy Castle's low-level ASN.1 classes (never a JCA
 * provider) for subject and issuer (RFC 4514), validity, serial, signature algorithm, public key and at most
 * `max-cert-extensions` extensions. No signature is verified.
 */
public object CertificateParser {
    public const val TOO_LARGE: String = CertParsing.TOO_LARGE
    public const val MALFORMED: String = CertParsing.MALFORMED
    public const val TOO_MANY_EXTENSIONS: String = "CERT-TOO-MANY-EXTENSIONS"
    public const val ASN1_BUDGET: String = "ASN1-BUDGET"

    private const val MAX_EXTENSION_CHARS = 512
    private const val ELLIPSIS = "…"

    /** An algorithm name or OID becomes an `ArgValue.Const` (at most 4096 bytes); an encoded OID can be longer as text. */
    private const val MAX_NAME_CHARS = 4096

    public fun parse(der: ByteArray, limits: Limits, nodes: WorkCounter): CertParse {
        if (der.size > limits.maxCertBytes) return CertParse.Rejected(TOO_LARGE)
        when (Der.walk(der, nodes)) {
            WalkStatus.OK -> Unit
            WalkStatus.BUDGET -> return CertParse.Rejected(ASN1_BUDGET)
            else -> return CertParse.Rejected(MALFORMED)
        }
        val cert = bc { Certificate.getInstance(ASN1Primitive.fromByteArray(der)) } ?: return CertParse.Rejected(MALFORMED)
        val exts = cert.tbsCertificate.extensions
        val oids = exts?.extensionOIDs.orEmpty()
        if (oids.size > limits.maxCertExtensions) return CertParse.Rejected(TOO_MANY_EXTENSIONS)
        val extensions = if (exts == null) {
            emptyList()
        } else {
            oids.map { oid -> extension(oid, exts.getExtension(oid)) ?: return CertParse.Rejected(MALFORMED) }.sortedBy { it.oid }
        }
        val spki = bc { cert.subjectPublicKeyInfo.encoded } ?: return CertParse.Rejected(MALFORMED)
        val notBefore = bc { cert.startDate.date.toInstant() } ?: return CertParse.Rejected(MALFORMED)
        val notAfter = bc { cert.endDate.date.toInstant() } ?: return CertParse.Rejected(MALFORMED)
        val subject = rfc4514(cert.subject) ?: return CertParse.Rejected(MALFORMED)
        val issuer = rfc4514(cert.issuer) ?: return CertParse.Rejected(MALFORMED)
        val signature = signatureName(cert.signatureAlgorithm)
        if (signature.length > MAX_NAME_CHARS) return CertParse.Rejected(MALFORMED)
        val selfIssued = bc { cert.subject.encoded.contentEquals(cert.issuer.encoded) } ?: false
        val ca = exts?.getExtension(Extension.basicConstraints)?.let { e -> bc { BasicConstraints.getInstance(e.parsedValue) } }
        val caRole = when {
            ca?.isCA == true && selfIssued -> CaRole.ROOT
            ca?.isCA == true -> CaRole.INTERMEDIATE
            ca != null || !selfIssued -> CaRole.LEAF
            else -> CaRole.UNKNOWN
        }
        val key = KeyLimits.checkSpki(cert.subjectPublicKeyInfo, limits)
        val details = CertDetails(
            sha256 = Hashing.sha256Hex(der),
            serialHex = cert.serialNumber.value.toByteArray().toHex(),
            subject = subject,
            issuer = issuer,
            notBefore = notBefore,
            notAfter = notAfter,
            signatureAlgorithm = signature,
            spkiSha256 = Hashing.sha256Hex(spki),
            caRole = caRole,
            selfIssued = selfIssued,
            extensions = extensions,
        )
        return CertParse.Ok(ParsedCertificate(der, details, spki, key))
    }

    /** JCA-style name of a signature AlgorithmIdentifier; the dotted OID when it is not in the table. */
    public fun signatureName(alg: AlgorithmIdentifier): String {
        val oid = alg.algorithm.id
        if (oid == PKCSObjectIdentifiers.id_RSASSA_PSS.id) {
            val digest = alg.parameters?.let { p -> bc { RSASSAPSSparams.getInstance(p).hashAlgorithm.algorithm.id } }
            return DIGESTS[digest ?: SHA1]?.let { "${it}withRSA/PSS" } ?: "RSASSA-PSS"
        }
        return SIGNATURES[oid] ?: oid
    }

    /**
     * RFC 4514 string: RDNs from the last to the first, `+` inside a multi-valued RDN, the §3 short names (CN, L, ST,
     * O, OU, C, STREET, DC, UID) and the dotted OID for any other type; values escaped by RFC 4514 rules.
     */
    private fun rfc4514(name: X500Name): String? = bc {
        name.rdNs.reversed().joinToString(",") { rdn ->
            rdn.typesAndValues.joinToString("+") { atv -> "${RFC4514_NAMES[atv.type.id] ?: atv.type.id}=${IETFUtils.valueToString(atv.value)}" }
        }
    }

    /** Extension value: readable for basicConstraints and keyUsage, otherwise lower-case hex; ≤ 512 characters. */
    private fun extension(oid: ASN1ObjectIdentifier, e: Extension): CertExtension? {
        val octets = e.extnValue.octets
        val readable = when (oid) {
            Extension.basicConstraints -> bc { BasicConstraints.getInstance(e.parsedValue) }?.let { bcText(it) } ?: return null
            Extension.keyUsage -> bc { KeyUsage.getInstance(e.parsedValue) }?.let { kuText(it) } ?: return null
            else -> null
        }
        val text = readable ?: octets.toHex()
        val value = if (text.length > MAX_EXTENSION_CHARS) text.take(MAX_EXTENSION_CHARS - ELLIPSIS.length) + ELLIPSIS else text
        return CertExtension(oid.id, EXTENSION_NAMES[oid.id], e.isCritical, value)
    }

    private fun bcText(b: BasicConstraints): String =
        if (b.isCA) "CA:true" + (b.pathLenConstraint?.let { ", pathlen:$it" } ?: "") else "CA:false"

    private fun kuText(k: KeyUsage): String = KEY_USAGE_BITS.filter { (bit, _) -> k.hasUsages(bit) }.joinToString(", ") { it.second }

    private const val SHA1 = "1.3.14.3.2.26"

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

    private val EXTENSION_NAMES = mapOf(
        Extension.subjectKeyIdentifier.id to "subjectKeyIdentifier",
        Extension.keyUsage.id to "keyUsage",
        Extension.subjectAlternativeName.id to "subjectAltName",
        Extension.basicConstraints.id to "basicConstraints",
        Extension.cRLDistributionPoints.id to "cRLDistributionPoints",
        Extension.certificatePolicies.id to "certificatePolicies",
        Extension.authorityKeyIdentifier.id to "authorityKeyIdentifier",
        Extension.extendedKeyUsage.id to "extKeyUsage",
        Extension.authorityInfoAccess.id to "authorityInfoAccess",
        Extension.nameConstraints.id to "nameConstraints",
    )

    private val KEY_USAGE_BITS = listOf(
        KeyUsage.digitalSignature to "digitalSignature",
        KeyUsage.nonRepudiation to "nonRepudiation",
        KeyUsage.keyEncipherment to "keyEncipherment",
        KeyUsage.dataEncipherment to "dataEncipherment",
        KeyUsage.keyAgreement to "keyAgreement",
        KeyUsage.keyCertSign to "keyCertSign",
        KeyUsage.cRLSign to "cRLSign",
        KeyUsage.encipherOnly to "encipherOnly",
        KeyUsage.decipherOnly to "decipherOnly",
    )
}
