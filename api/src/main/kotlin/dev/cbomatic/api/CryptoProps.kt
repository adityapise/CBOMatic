@file:UseSerializers(LocalDateIsoSerializer::class, InstantUtcSerializer::class, SortedMapSerializer::class)
@file:OptIn(ExperimentalSerializationApi::class)

package dev.cbomatic.api

import dev.cbomatic.api.ModelOrder.requireSortedDistinct
import java.time.Instant
import java.time.LocalDate
import java.util.SortedMap
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.UseSerializers
import kotlinx.serialization.json.JsonClassDiscriminator

private const val MAX_VALUE_CHARS = 512

/** Typed properties of an asset, one subtype per asset type (Appendix C). */
@Serializable
@JsonClassDiscriminator("kind")
public sealed interface CryptoProps

/** Properties of an algorithm asset. */
@Serializable
@SerialName("algorithm")
public data class AlgorithmProps(
    /** Verbatim JCA/OID/native text; sanitised at output. */
    val raw: String,
    /** Normaliser base token (A.14): AES, DESEDE, RSA, ECDSA, SHA1, … */
    val base: String,
    /** cryptography-defs name, e.g. AES-128-GCM. */
    val registryName: String?,
    /** CycloneDX 1.7 algorithmFamily. */
    val family: String?,
    val taxonomy: Taxonomy,
    /** CycloneDX primitive enum value. */
    val primitive: String,
    val mode: String?,
    val padding: String?,
    val keySize: Int?,
    val paramSet: String?,
    val curve: String?,
    val digest: String?,
    val mgfDigest: String?,
    val tagLengthBits: Int?,
    val iterations: Int?,
    /** Observed functions only: keygen, encrypt, decrypt, sign, verify, digest, tag, wrap, unwrap, keyderive, … */
    val functions: List<String>,
    val purpose: Purpose?,
    val provider: String?,
    val oid: String?,
    val classicalLevel: Int?,
    val nistQLevel: Int?,
    val hndl: Hndl,
    val flags: List<AlgFlag>,
    /** "observed" or "default" (Keystore default, M0 F4). */
    val keySizeSource: String? = null,
    /**
     * Normaliser facts written as `cbomatic:` properties (A.14), keyed by the full property name:
     * `cbomatic:mgf1Default`, `cbomatic:padding`, `cbomatic:encoding`, `cbomatic:rawCurve`.
     */
    val properties: SortedMap<String, String> = sortedMapOf(),
) : CryptoProps {
    init {
        requireSortedDistinct(functions, "functions")
        requireSortedDistinct(flags, "flags")
    }
}

/** Properties of a certificate asset. Names are RFC 4514. */
@Serializable
@SerialName("certificate")
public data class CertificateProps(
    val sha256: String,
    val serialHex: String?,
    val subject: String?,
    val issuer: String?,
    val notBefore: Instant?,
    val notAfter: Instant?,
    val roles: List<CertRole>,
    val caRole: CaRole,
    val fileExtension: String?,
    val extensions: List<CertExtension>,
    val inPublicRootStore: Boolean?,
    val pinDbLabel: String?,
    val debugSigner: Boolean,
    /** True when the certificate is known only from the pin database (no DER in the artefact). */
    val fromPinDbOnly: Boolean,
) : CryptoProps {
    init {
        requireSortedDistinct(roles, "roles")
    }
}

/** One certificate extension; the value is at most 512 characters. */
@Serializable
public data class CertExtension(val oid: String, val name: String?, val critical: Boolean, val value: String) {
    init {
        require(value.length <= MAX_VALUE_CHARS) { "extension value longer than $MAX_VALUE_CHARS characters" }
    }
}

/** Properties of a public or private key asset. Private key bytes are never stored. */
@Serializable
@SerialName("key")
public data class KeyProps(
    /** public-key or private-key. */
    val keyType: String,
    val size: Int?,
    val curve: String?,
    val spkiSha256: String?,
    val keyKind: KeyKind,
    /** TEE or StrongBox. */
    val securedBy: String?,
    val privateKeyShipped: Boolean,
) : CryptoProps

/** Properties of a hard-coded secret key. Only the shape of the secret is kept (§5.5). */
@Serializable
@SerialName("secret")
public data class SecretKeyProps(
    val algorithm: String,
    val secret: ArgValue.Secret,
    val sha256IfHighEntropy: String?,
    val sinkApi: String,
    /** APP, SDK_UNDER_ANALYSIS, LIBRARY:<name> or UNATTRIBUTED; part of the low-entropy identity. */
    val ownerKind: String,
) : CryptoProps {
    init {
        require(sha256IfHighEntropy == null || secret.entropy == EntropyClass.HIGH) { "a low-entropy secret gets no hash" }
    }
}

/** Properties of a Keystore key template (KeyGenParameterSpec). */
@Serializable
@SerialName("keydef")
public data class KeyTemplateProps(
    val alias: String?,
    val size: Int?,
    val sizeSource: String,
    val purposes: List<String>,
    val blockModes: List<String>,
    val paddings: List<String>,
    val digests: List<String>,
    val strongBox: Boolean?,
    val userAuthRequired: Boolean?,
    val unlockedDeviceRequired: Boolean?,
    val attestation: Boolean?,
) : CryptoProps {
    init {
        requireSortedDistinct(purposes, "purposes")
        requireSortedDistinct(blockModes, "blockModes")
        requireSortedDistinct(paddings, "paddings")
        requireSortedDistinct(digests, "digests")
    }
}

/** Properties of a certificate or key pin. The base64 value keeps its case. */
@Serializable
@SerialName("pin")
public data class PinProps(
    /** sha256 or sha1. */
    val alg: String,
    val base64: String,
    val hosts: List<String>,
    /** nsc, okhttp, js or native. */
    val source: String,
    val expiration: LocalDate?,
    val pinSetId: String,
    val pinSetSize: Int,
    val matchedCertRef: String?,
    /** §5.3 pin-db sentence ("pinned: <CA name>, …" or the unknown-pin text); null when no lookup ran (P11b, P16a). */
    val pinDbText: String? = null,
) : CryptoProps {
    init {
        requireSortedDistinct(hosts, "hosts")
    }
}

/** Properties of a protocol (TLS) asset. A null list means the platform default. */
@Serializable
@SerialName("protocol")
public data class ProtocolProps(
    /** tls. */
    val type: String,
    /** platform, bundled:conscrypt@x, bundled:<lib>@<ver> or dart. */
    val stack: String,
    val versions: List<String>?,
    /** e.g. "API 24–35: TLS 1.0–1.3" or "lower bound unknown". */
    val platformRange: String?,
    val sslContextName: String?,
    /** IANA names. */
    val cipherSuites: List<String>?,
    val tlsGroups: List<String>?,
    val cleartextPermitted: Boolean?,
    val overridePins: Boolean?,
    /** TRUST_ALL, HOSTNAME_ALL. */
    val codeFindings: List<String>,
    val domains: List<String>,
    val appliesToStack: String,
    /** A.4 match key: lowest explicitly requested version below TLS 1.2; null on platform defaults (§5.3). */
    val minExplicitVersion: String? = null,
    /**
     * A.4 match key (TRI01-5): true when [cleartextPermitted] comes only from NSC configurations whose domains all end
     * in `.onion`; null when cleartext is not permitted.
     */
    val cleartextOnionOnly: Boolean? = null,
) : CryptoProps {
    init {
        requireSortedDistinct(codeFindings, "codeFindings")
        requireSortedDistinct(domains, "domains")
    }
}
