package dev.cbomatic.api

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/** The seven CBOM asset types (DESIGN §6.1). */
@Serializable
public enum class AssetType { ALGORITHM, CERTIFICATE, KEY, SECRET_KEY, KEY_TEMPLATE, PIN, PROTOCOL }

/** Who owns code or a library (§5.8). */
@Serializable
public enum class ComponentKind { APP, SDK_UNDER_ANALYSIS, LIBRARY, NATIVE_LIB, PROTECTOR, PLATFORM, DYNAMIC_LOAD_CANDIDATE, UNATTRIBUTED }

/** How an occurrence was seen: a call, a configuration, or only a capability. */
@Serializable
public enum class Usage { CALLED, CONFIG, CAPABILITY }

/** Confidence of an occurrence; CycloneDX 0.9 / 0.6 / 0.3. */
@Serializable
public enum class Confidence { HIGH, MEDIUM, LOW }

/** Asset status (§7.1). Declaration order is the precedence, most urgent first. */
@Serializable
public enum class Status { WEAK_NOW, ACTION_REQUIRED, QUANTUM_VULNERABLE, LEGACY, UNKNOWN, HYBRID, PQC, QUANTUM_RESISTANT }

/** Quantum status of an asset, taken only from QV-, PQC-, HYB- and -OK rules (§7.1). */
@Serializable
public enum class QuantumStatus { QUANTUM_VULNERABLE, HYBRID, PQC, QUANTUM_RESISTANT, UNKNOWN }

/** Severity of a rule hit. Declaration order is most severe first. */
@Serializable
public enum class Severity { CRITICAL, HIGH, MEDIUM, LOW, INFO }

/** Who has to act on a rule hit (§7.1); written in kebab-case. */
@Serializable
public enum class ActionOwner {
    @SerialName("vendor-now") VENDOR_NOW,
    @SerialName("vendor-plan") VENDOR_PLAN,
    @SerialName("platform") PLATFORM,
    @SerialName("library-owner") LIBRARY_OWNER,
    @SerialName("none") NONE,
}

/** Coverage level of a scan (§5.7). */
@Serializable
public enum class CoverageLevel { FULL, REDUCED, MINIMAL }

/** Entropy class of a hard-coded secret (A.15). */
@Serializable
public enum class EntropyClass { LOW, HIGH }

/** Reachability of an occurrence; only `UNKNOWN` until a reachability tier exists. */
@Serializable
public enum class Reachability { UNKNOWN }

/** Where a field value came from: the artefact, the vendor's declaration, both, or a disagreement. */
@Serializable
public enum class Provenance { OBSERVED, DECLARED, OBSERVED_AND_DECLARED, CONFLICT }

/** Why a field cannot be observed in the artefact (§6.1); written in kebab-case. */
@Serializable
public enum class UnobservableReason {
    @SerialName("not-in-artefact") NOT_IN_ARTEFACT,
    @SerialName("runtime-value") RUNTIME_VALUE,
    @SerialName("platform-default") PLATFORM_DEFAULT,
    @SerialName("device-generated") DEVICE_GENERATED,
    @SerialName("protector-internal") PROTECTOR_INTERNAL,
}

/** Outcome of an analyzer unit that did not finish normally. */
@Serializable
public enum class DiagnosticStatus { FAILED, BUDGET_EXCEEDED, TIMED_OUT, OOM, CRASHED, SKIPPED }

/** Relation between assets (`PROTECTED_BY` arrives in v0.2). */
@Serializable
public enum class RelationKind { SIGNATURE_ALG, PUBLIC_KEY, ALGORITHM }

/** Algorithm family group used by rules. */
@Serializable
public enum class Taxonomy { RSA, ECC, FFDH, DSA, SYM, HASH, MAC, KDF, DRBG, PQC, HYBRID, OTHER }

/** Purpose of a digest or MAC, when known; written in kebab-case. */
@Serializable
public enum class Purpose {
    @SerialName("unknown") UNKNOWN,
    @SerialName("signature") SIGNATURE,
    @SerialName("key-derivation") KEY_DERIVATION,
    @SerialName("integrity") INTEGRITY,
    @SerialName("cache-key") CACHE_KEY,
}

/** Harvest-now-decrypt-later exposure. */
@Serializable
public enum class Hndl { YES, NO, UNKNOWN }

/** Kind of key material; written in kebab-case. */
@Serializable
public enum class KeyKind {
    @SerialName("embedded") EMBEDDED,
    @SerialName("hardcoded-secret") HARDCODED_SECRET,
    @SerialName("device-generated-template") DEVICE_GENERATED_TEMPLATE,
    @SerialName("signing-key") SIGNING_KEY,
    @SerialName("upload-key") UPLOAD_KEY,
    @SerialName("pinned-key-hash") PINNED_KEY_HASH,
}

/** Role of a certificate in the artefact; written in kebab-case. */
@Serializable
public enum class CertRole {
    @SerialName("apk-signer") APK_SIGNER,
    @SerialName("upload-key") UPLOAD_KEY,
    @SerialName("trust-anchor") TRUST_ANCHOR,
    @SerialName("embedded") EMBEDDED,
    @SerialName("pinned") PINNED,
}

/** Position of a certificate in a chain. */
@Serializable
public enum class CaRole { ROOT, INTERMEDIATE, LEAF, UNKNOWN }

/** Facts about an algorithm use that rules match on. */
@Serializable
public enum class AlgFlag {
    CONST_IV, IV_EQUALS_KEY, CONST_SEED, KDF_INPUT_CONST, KDF_INPUT_DEVICE_ID, APK_SIGNING,
    SIGNATURE_CONTEXT, SELF_SIGNATURE, PROVIDER_DEFAULT_PADDING, DEFAULTED_MODE,

    /** crypto-js made the key from a text with MD5 and one round (H07). */
    PASSPHRASE_MD5_KDF,
}

/**
 * What RSA means today for one RSA algorithm asset (F02b), decided by the policy engine. [text] is what every output
 * prints; the order is the order of the decision.
 */
@Serializable
public enum class RsaToday(public val text: String) {
    WEAK_TODAY("WEAK TODAY"),
    WEAK_ONLY_STORED("WEAK KEY, ONLY STORED IN BUNDLED CODE"),
    CHECK("CHECK: could be weak"),
    NO_KEY_SIZE("NOT DETERMINED: key size"),
    NO_USE("NOT DETERMINED: use"),
    FINE_TODAY("FINE TODAY, quantum-vulnerable"),
    ;

    public companion object {
        /** Rule IDs that ask a person to look at an RSA place. */
        public const val CHECK_RULE_PREFIX: String = "CHECK-RSA"

        /** Rule IDs about the APK file, not about RSA: they keep the status of the asset and do not count here. */
        public val FILE_RULES: Set<String> = setOf("FIND-JANUS-POLYGLOT", "SIGN-V32-STRIPPED")

        /** The value on the row of one rule hit: the row of a check says "to check", whatever else the asset has. */
        public fun ofRow(asset: Asset, hit: RuleHit): RsaToday? = asset.rsaToday?.let { if (hit.ruleId.startsWith(CHECK_RULE_PREFIX)) CHECK else it }
    }
}
