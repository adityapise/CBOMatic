package dev.cbomatic.analyzers.signing

import dev.cbomatic.api.SignatureAlgorithmId
import dev.cbomatic.api.SignerCertRef

/** One pair of the APK Signing Block as listed in the report (§5.4): id, name from `signing-blocks.yaml`, kind, size. */
public data class BlockSummary(val id: String, val name: String?, val kind: String, val size: Int) {
    public companion object {
        public const val SIGNATURE: String = "signature"
        public const val NON_SIGNATURE: String = "non-signature"
        public const val UNKNOWN: String = "unknown"
    }
}

/** The effective signer of one scheme for an SDK range (v3/v3.1/v3.2), or for all levels (v1/v2: range null). */
public data class SignerRange(val scheme: String, val minSdk: Int?, val maxSdk: Int?, val certSha256: String, val algorithms: List<String>)

/**
 * Signing facts of one container (APK, inner APK of an `.apks`, or the AAB), published as [SigningAnalyzer.SIGNING_FACTS].
 * The merger builds `ArtefactProvenance.signerCerts` from [signerCerts] and the A.4 `input.*` / `signing.v32.*` match
 * keys from the flags (P16a).
 */
public data class SigningFacts(
    val container: String,
    val blocks: List<BlockSummary>,
    val signers: List<SignerRange>,
    /** Sorted by (sha256, role); historical lineage keys included. */
    val signerCerts: List<SignerCertRef>,
    val v1Only: Boolean,
    val v1Sha1Only: Boolean,
    val v32Present: Boolean,
    /** `signing.v32.hybridPair`: exactly two signers, same SDK range, one ML-DSA and one classical (HYB-APK-V32). */
    val v32HybridPair: Boolean,
    /** `signing.v32.stripped`: a v3.0/v3.1 signer carries the hybrid min-SDK attribute and no v3.2 block exists. */
    val v32Stripped: Boolean,
    val debugSigner: Boolean,
    /** SHA-256 of signer certificates whose notAfter is before the as-of date (SIGN-CERT-EXPIRED input). */
    val expiredSigners: List<String>,
    /** apksig verdict; null when not run (AAB, key refused by limits, unreadable APK). */
    val verified: Boolean?,
    /** A key or certificate was refused by the §4.7 limits; apksig did not run. */
    val keyUnsupported: Boolean,
    /** AAB only: the declared app-signing certificate (provenance DECLARED), else null (unobservable: not-in-artefact). */
    val appSigningCertSha256: String? = null,
)

/**
 * APK signature algorithm ids → JCA names for the normaliser (apksig 9.5.3 `SignatureAlgorithm`; verity variants map
 * to the same JCA name). Ids apksig does not know come from `signing-blocks.yaml` (`0x0501` ML-DSA).
 */
public object SigningAlgorithms {
    private val APKSIG = mapOf(
        0x0101 to "SHA256withRSA/PSS",
        0x0102 to "SHA512withRSA/PSS",
        0x0103 to "SHA256withRSA",
        0x0104 to "SHA512withRSA",
        0x0201 to "SHA256withECDSA",
        0x0202 to "SHA512withECDSA",
        0x0301 to "SHA256withDSA",
        0x0421 to "SHA256withRSA",
        0x0423 to "SHA256withECDSA",
        0x0425 to "SHA256withDSA",
    )

    /** `0x0103`-style text for ids. */
    public fun hex(id: Int): String = "0x%04x".format(id)

    /** JCA name, or the hex id for an unknown algorithm (kept raw, normalised as unknown). */
    public fun name(id: Int, extra: List<SignatureAlgorithmId>): String =
        APKSIG[id] ?: extra.firstOrNull { it.id == hex(id) }?.name ?: hex(id)

    /** True for an id that `signing-blocks.yaml` names ML-DSA. */
    public fun isMlDsa(id: Int, extra: List<SignatureAlgorithmId>): Boolean = extra.any { it.id == hex(id) && it.name == ML_DSA }

    /** v1 PKCS#7 signer: digest OID + key algorithm → `SHA1withRSA`, `SHA256withDSA`, `SHA256withECDSA`. */
    public fun v1Name(digestOid: String?, keyAlgorithm: String): String? {
        val digest = V1_DIGESTS[digestOid] ?: return null
        val key = when (keyAlgorithm) {
            "RSA" -> "RSA"
            "DSA" -> "DSA"
            "EC" -> "ECDSA"
            else -> return null
        }
        return "${digest}with$key"
    }

    public const val ML_DSA: String = "ML-DSA"

    private val V1_DIGESTS = mapOf(
        "1.3.14.3.2.26" to "SHA1",
        "2.16.840.1.101.3.4.2.4" to "SHA224",
        "2.16.840.1.101.3.4.2.1" to "SHA256",
        "2.16.840.1.101.3.4.2.2" to "SHA384",
        "2.16.840.1.101.3.4.2.3" to "SHA512",
    )
}
