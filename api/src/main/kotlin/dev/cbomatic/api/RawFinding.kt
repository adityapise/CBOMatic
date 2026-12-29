@file:UseSerializers(LocalDateIsoSerializer::class, InstantUtcSerializer::class, SortedMapSerializer::class)
@file:OptIn(ExperimentalSerializationApi::class)

package dev.cbomatic.api

import java.time.Instant
import java.time.LocalDate
import java.util.SortedMap
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.UseSerializers
import kotlinx.serialization.json.JsonClassDiscriminator

/**
 * Analyzer output; the normaliser and merger turn it into [Asset]s (Appendix C).
 * [componentHint] is a class or package (DEX), a library path (native), "manifest" or "signing"; the attributor resolves it.
 */
@Serializable
@JsonClassDiscriminator("kind")
public sealed interface RawFinding {
    public val loc: Location
    public val componentHint: String?
    public val usage: Usage
    public val confidence: Confidence
    public val analyzer: String
}

/** An algorithm used at a call site or in configuration. */
@Serializable
@SerialName("alg")
public data class AlgorithmUse(
    override val loc: Location,
    override val componentHint: String?,
    override val usage: Usage,
    override val confidence: Confidence,
    override val analyzer: String,
    val sinkApi: String,
    val rawAlgorithm: ArgValue,
    val provider: ArgValue?,
    /** keySize, curve, tagLen, iterations, mode, functions, … */
    val params: SortedMap<String, ArgValue>,
    val flags: List<AlgFlag>,
    val purpose: Purpose?,
) : RawFinding

/** A certificate found in the artefact. */
@Serializable
@SerialName("cert")
public data class CertificateFound(
    override val loc: Location,
    override val componentHint: String?,
    override val usage: Usage,
    override val confidence: Confidence,
    override val analyzer: String,
    val derBase64: String,
    val role: CertRole,
    val fileExtension: String?,
    /** Fields parsed within the §4.7 limits (P14a material analyzer); null when the producer did not parse them. */
    val details: CertDetails? = null,
) : RawFinding

/**
 * A certificate parsed within the §4.7 limits; no signature is verified. Names are RFC 4514; [signatureAlgorithm] is a
 * JCA name (`SHA256withRSA`) or the dotted OID; [extensions] are sorted by OID, at most `max-cert-extensions` of them.
 */
@Serializable
public data class CertDetails(
    val sha256: String,
    val serialHex: String,
    val subject: String,
    val issuer: String,
    val notBefore: Instant,
    val notAfter: Instant,
    val signatureAlgorithm: String,
    val spkiSha256: String,
    val caRole: CaRole,
    /** Subject equals issuer byte for byte; the self-signature is not verified. */
    val selfIssued: Boolean,
    val extensions: List<CertExtension>,
)

/** A public key found in the artefact. */
@Serializable
@SerialName("pubkey")
public data class PublicKeyFound(
    override val loc: Location,
    override val componentHint: String?,
    override val usage: Usage,
    override val confidence: Confidence,
    override val analyzer: String,
    val spkiBase64: String,
    val keyKind: KeyKind,
) : RawFinding

/** A private key found in the artefact; no key bytes, only type, size and the derived public key's hash. */
@Serializable
@SerialName("privkey")
public data class PrivateKeyFound(
    override val loc: Location,
    override val componentHint: String?,
    override val usage: Usage,
    override val confidence: Confidence,
    override val analyzer: String,
    val keyType: String,
    val size: Int?,
    val derivedSpkiSha256: String?,
    /** The OID of an EC key's named curve. Its size alone does not name one: P-224 and secp224k1 both have 224 bits (F02f). */
    val curve: String? = null,
) : RawFinding

/** A hard-coded secret key; only its shape (§5.5). */
@Serializable
@SerialName("secret")
public data class SecretKeyFound(
    override val loc: Location,
    override val componentHint: String?,
    override val usage: Usage,
    override val confidence: Confidence,
    override val analyzer: String,
    val algorithm: String,
    val secret: ArgValue.Secret,
    val sha256IfHighEntropy: String?,
    val sinkApi: String,
) : RawFinding {
    init {
        require(sha256IfHighEntropy == null || secret.entropy == EntropyClass.HIGH) { "a low-entropy secret gets no hash" }
    }
}

/** A Keystore key template. */
@Serializable
@SerialName("keydef")
public data class KeyTemplateFound(
    override val loc: Location,
    override val componentHint: String?,
    override val usage: Usage,
    override val confidence: Confidence,
    override val analyzer: String,
    val alias: String?,
    val algorithm: String,
    val props: KeyTemplateProps,
    /** RSA sizes the builder can set when more than one (`1024`, `4096`, `unknown`), and then [props] has no size. */
    val sizes: List<String> = emptyList(),
    /** The curve an EC key's builder names, when exactly one is readable; it decides the size (F02f). */
    val curve: String? = null,
    /** The builder sets a spec for an EC key, but its curve cannot be read; a size of 256 bits then names no curve (F02f). */
    val curveUnread: Boolean = false,
) : RawFinding

/** A pin (NSC, OkHttp, JS or native). */
@Serializable
@SerialName("pin")
public data class PinFound(
    override val loc: Location,
    override val componentHint: String?,
    override val usage: Usage,
    override val confidence: Confidence,
    override val analyzer: String,
    val alg: String,
    val base64: String,
    val hosts: List<String>,
    val source: String,
    val expiration: LocalDate?,
    val pinSetId: String,
    val pinSetSize: Int,
    /** Pin-db lookup (A.12, P11b); null when no lookup ran. */
    val pinDb: PinDbResult? = null,
) : RawFinding

/**
 * Result of one pin-db lookup (A.12): the chosen CA certificate, or null when the hash is not a known public CA key.
 * [text] is the §5.3 sentence ("pinned: <CA name>, ECDSA P-256, role intermediate, in public root store" or the
 * unknown-pin text).
 */
@Serializable
public data class PinDbResult(val match: PinDbCert?, val text: String)

/**
 * One CA certificate from the pin-db (A.12 record and certificate fields). [spkiSha256] is lower-case hex; [stores] are
 * the root programmes (`apple`, `chrome`, `microsoft`, `mozilla`), sorted; [expired] is measured at the as-of date.
 */
@Serializable
public data class PinDbCert(
    val certSha256: String,
    val label: String,
    val subject: String,
    val issuer: String,
    val notBefore: Instant,
    val notAfter: Instant,
    val caRole: CaRole,
    val stores: List<String>,
    val inPublicRootStore: Boolean,
    val expired: Boolean,
    /** RSA, EC or another JCA key algorithm name. */
    val keyAlg: String,
    /** Named curve (`P-256`) for EC keys, else null. */
    val curve: String?,
    val keySize: Int?,
    val spkiSha256: String,
)

/** A TLS configuration. A null list means the platform default. */
@Serializable
@SerialName("proto")
public data class ProtocolConfigFound(
    override val loc: Location,
    override val componentHint: String?,
    override val usage: Usage,
    override val confidence: Confidence,
    override val analyzer: String,
    val versions: List<String>?,
    val sslContextName: String?,
    val cipherSuites: List<String>?,
    val tlsGroups: List<String>?,
    val stack: String,
    val cleartextPermitted: Boolean?,
    val overridePins: Boolean?,
    val domains: List<String>,
    /** A.19 platform-default range text for the app's API range; only when [versions] is null and the stack is `platform`. */
    val platformRange: String? = null,
    /** `platform` on every NSC-derived configuration (§5.3 stack scope); null otherwise. */
    val appliesToStack: String? = null,
    /**
     * The lowest protocol version the app explicitly asks for, below TLS 1.2 (`SSLv3`, `TLSv1`, `TLSv1.1`), from a
     * versioned `SSLContext` name or enabled protocols (§5.3, A.16); null on platform defaults and for `TLS`/`Default`.
     */
    val minExplicitVersion: String? = null,
    /** Device range of [minExplicitVersion] for `SSLContext` names: "applies on API 24–25 devices"; null otherwise. */
    val minExplicitScope: String? = null,
    /** NSC: this configuration's domains all end in `.onion` (Tor encrypts that traffic end to end; TRI01-5). */
    val cleartextOnionOnly: Boolean = false,
) : RawFinding

/** A risky TLS code pattern: TRUST_ALL or HOSTNAME_ALL. */
@Serializable
@SerialName("code")
public data class CodeFinding(
    override val loc: Location,
    override val componentHint: String?,
    override val usage: Usage,
    override val confidence: Confidence,
    override val analyzer: String,
    val code: String,
    val stack: String,
) : RawFinding

/** A library detected by its markers; [provides] become CAPABILITY occurrences. */
@Serializable
@SerialName("lib")
public data class LibraryFound(
    override val loc: Location,
    override val componentHint: String?,
    override val usage: Usage,
    override val confidence: Confidence,
    override val analyzer: String,
    val name: String,
    val version: String?,
    val ecosystem: String,
    /** JSON name `componentKind`: `kind` is the [RawFinding] class discriminator (spool files, P20 fix). */
    @SerialName("componentKind") val kind: ComponentKind,
    val provides: List<String>,
    val notes: List<String>,
    val markers: List<String>,
) : RawFinding

/**
 * A fact about the input: JANUS, V1_ONLY, V1_SHA1_ONLY, DEBUGGABLE, V32_PRESENT, KNOWN_SIGNING_BLOCK, UNKNOWN_SIGNING_BLOCK;
 * signing (P13): V32_HYBRID_PAIR, V32_STRIPPED, DEBUG_SIGNER, AAB_PQ_SIGNING_NOT_VISIBLE, APP_SIGNING_CERT;
 * NSC INFO lines (P11a): NSC_UNUSED, NSC_OTHER_QUALIFIERS, CLEARTEXT_DEFAULT_OLD_DEVICES, PINS_NOT_CREDITED;
 * material (P14a): KEYSTORE (JKS, JCEKS, PKCS#12; contents not readable), POSSIBLE_KEYSTORE (BKS/UBER header only, LOW).
 */
@Serializable
@SerialName("input")
public data class InputFact(
    override val loc: Location,
    override val componentHint: String?,
    override val usage: Usage,
    override val confidence: Confidence,
    override val analyzer: String,
    val code: String,
    val detail: String,
) : RawFinding
