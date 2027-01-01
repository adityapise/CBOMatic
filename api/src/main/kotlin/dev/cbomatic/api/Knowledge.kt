package dev.cbomatic.api

import kotlinx.serialization.Serializable

/**
 * Knowledge data of Appendix A.16, loaded strictly by the engine from `cbomatic/knowledge/` and handed to analyzers
 * through [AnalysisContext.knowledge] (P08 owner decision 1). Every entry names its source and licence.
 */
@Serializable
public data class Knowledge(
    val libraries: List<KnownLibrary>,
    val protectors: List<KnownProtector>,
    val hashAllowlist: List<HashAllowEntry>,
    val jsMarkers: List<JsMarker> = emptyList(),
    val nativeFingerprints: NativeFingerprints = NativeFingerprints(emptyList(), null),
    val signingBlocks: SigningBlocks = SigningBlocks(1, emptyList(), emptyList(), emptyList()),
    val tlsContextNames: TlsContextNames = TlsContextNames(1, emptyList()),
    val frameworks: FrameworkData = FrameworkData.EMPTY,
    val ruleExceptions: List<RuleException> = emptyList(),
) {
    /** Libraries whose entry is enabled (`npci-cl` stays disabled until M0 F9 gives its prefix). */
    public val enabledLibraries: List<KnownLibrary> get() = libraries.filter { it.enabled }

    public companion object {
        public val EMPTY: Knowledge = Knowledge(emptyList(), emptyList(), emptyList())
    }
}

/** One `libraries.yaml` entry (A.16). Prefixes are dotted with a trailing dot (`org.bouncycastle.`). */
@Serializable
public data class KnownLibrary(
    /** Knowledge id, used by component-note rules (`bouncy-castle`). */
    val name: String,
    val display: String,
    val kind: ComponentKind,
    /** android, js or native. */
    val ecosystem: String,
    val packagePrefixes: List<String> = emptyList(),
    /** Globs on the file name (`libcronet.*.so`). */
    val nativeLibs: List<String> = emptyList(),
    /** Names of `native` methods in DEX; JNI keeps them under R8 (Conscrypt `NativeCrypto`; P08 owner decision 3). */
    val nativeMethods: List<String> = emptyList(),
    /** Constant names a `java.security.Provider` subclass passes to its super constructor (`BC`; §5.8). */
    val providerNames: List<String> = emptyList(),
    /** Marker strings found in DEX string constants (type URLs, the BC info string). */
    val strings: List<String> = emptyList(),
    val version: VersionHints? = null,
    /** §5.1.3: runtime-determined call sites inside the library's subtree are suppressed. */
    val suppressRuntimeCalls: Boolean = false,
    /** CAPABILITY list. */
    val provides: List<String> = emptyList(),
    /** Component-note rule ids (`LIB-DEPRECATED`). */
    val notes: List<String> = emptyList(),
    val enabled: Boolean = true,
    val source: String,
    val licence: String,
)

/** Where a library's version can be read (§5.8). */
@Serializable
public data class VersionHints(
    /** A regex on marker strings; group 1 is the version. */
    val string: String? = null,
    /**
     * The Maven group id: `META-INF/maven/<group>/<artifact>/pom.properties` and `META-INF/<group>_<artifact>.version`.
     */
    val pomProperties: String? = null,
    /** A version constant as `<dotted class>.<field>` (`okhttp3.OkHttp.VERSION`; P08 owner decision 3). */
    val constant: String? = null,
)

/** One `protectors.yaml` entry (A.16); a match only adds a name (§5.7). */
@Serializable
public data class KnownProtector(
    val name: String,
    val nativeLibs: List<String> = emptyList(),
    val classPrefixes: List<String> = emptyList(),
    val assetPatterns: List<String> = emptyList(),
    val strings: List<String> = emptyList(),
    val source: String,
    val licence: String,
)

/** One `hash-allowlist.yaml` entry (A.16): digests called in these classes are cache keys. */
@Serializable
public data class HashAllowEntry(
    val classPrefix: String,
    val reason: String,
    val source: String,
    val licence: String,
)

/**
 * One `rule-exceptions.yaml` entry (FIX06, TRI01-4): asset rule [rule] gives no hit on an asset whose occurrences all
 * lie in classes under [classPrefix] (dotted: a class name, its inner classes, or a package ending in `.`). The asset
 * itself and every other rule stay; [reason] says why the rule's risk is not there.
 */
@Serializable
public data class RuleException(
    val rule: String,
    val classPrefix: String,
    val reason: String,
    val source: String,
    val licence: String,
) {
    /** True if the dotted class [cls] is covered by this entry. */
    public fun covers(cls: String): Boolean =
        if (classPrefix.endsWith(".")) cls.startsWith(classPrefix) else cls == classPrefix || cls.startsWith("$classPrefix$")
}

/**
 * One `js-markers.yaml` entry (A.16). [strings] are groups of whole strings of the library's own code: in a Hermes file
 * whose string table is read, the library is named only when every string of one group is an entry. [markers] are what
 * a text or an unreadable bundle is searched for, and what counts in a readable file for a library without a group.
 */
@Serializable
public data class JsMarker(
    val library: String,
    val markers: List<String>,
    val strings: List<List<String>> = emptyList(),
    val notes: List<String> = emptyList(),
    val source: String,
    val licence: String,
)

/** `native-fingerprints.yaml` (A.16): version fingerprints and PQC markers (CAPABILITY only). */
@Serializable
public data class NativeFingerprints(
    val fingerprints: List<NativeFingerprint>,
    val pqcMarkers: PqcMarkers?,
)

/**
 * A regex on read-only PT_LOAD strings, or on the library's file name when [on] is `fileName` (Cronet); [version] is
 * the regex group holding the version, null when never versioned.
 */
@Serializable
public data class NativeFingerprint(
    val name: String,
    val regex: String,
    val version: Int? = null,
    val enabled: Boolean = true,
    /** `string` (PT_LOAD strings) or `fileName`. */
    val on: String = ON_STRING,
    val source: String,
    val licence: String,
) {
    public companion object {
        public const val ON_STRING: String = "string"
        public const val ON_FILE_NAME: String = "fileName"
    }
}

/**
 * PQC marker strings and DER OID prefixes (hex) in native libraries. [draftStrings] are pre-standard hybrids
 * (`X25519Kyber768Draft00`, M0-11): they give only a library note, never a PQC capability.
 */
@Serializable
public data class PqcMarkers(
    val strings: List<String>,
    val derOidPrefixes: List<String>,
    val draftStrings: List<String> = emptyList(),
    val source: String,
    val licence: String,
)

/** `signing-blocks.yaml` (A.16, M0-06). Ids are written in hex (`0x70e1c89f`). */
@Serializable
public data class SigningBlocks(
    val schemaVersion: Int,
    val blocks: List<SigningBlockId>,
    val v3Attributes: List<SigningAttributeId>,
    val signatureAlgorithms: List<SignatureAlgorithmId>,
)

/** A known APK Signing Block id; [kind] is `signature` or `non-signature`. */
@Serializable
public data class SigningBlockId(val id: String, val name: String, val kind: String, val source: String, val licence: String)

/** A v3.0 / v3.1 signer additional-attribute id. */
@Serializable
public data class SigningAttributeId(val id: String, val name: String, val source: String, val licence: String)

/** A signature algorithm id not known to apksig. */
@Serializable
public data class SignatureAlgorithmId(
    val id: String,
    val name: String,
    val digest: String,
    val keyOids: List<String>,
    val source: String,
    val licence: String,
)

/** `tls-context-names.yaml` (A.16, M0-10 F15): what each `SSLContext.getInstance` name enables per device API level. */
@Serializable
public data class TlsContextNames(val schemaVersion: Int, val names: List<TlsContextName>) {
    /** The entry for [name]; JCA looks names up case-insensitively. */
    public fun find(name: String): TlsContextName? = names.firstOrNull { it.name.equals(name, ignoreCase = true) }
}

/**
 * One context name. [enables] covers every device API level where the name is registered; [absentFrom] is the first
 * level where `getInstance` throws `NoSuchAlgorithmException` for good (`SSLv3`: 26).
 */
@Serializable
public data class TlsContextName(
    val name: String,
    val enables: List<TlsEnabledRange>,
    val absentFrom: Int? = null,
    val source: String,
    val licence: String,
) {
    /** The protocols enabled on device [api], or null when the name is not registered there. */
    public fun at(api: Int): List<String>? = enables.firstOrNull { r -> api >= r.fromApi && r.toApi.let { it == null || api <= it } }?.protocols
}

/**
 * `frameworks.yaml` (A.16, M0-11): marker files and code entries of the §5.7 cross-platform frameworks, and the .NET
 * assembly-store layouts. Globs run on container-relative paths: `*` and `?` stay inside one folder, `**` + `/` spans
 * folders.
 */
@Serializable
public data class FrameworkData(
    val schemaVersion: Int,
    val frameworks: List<FrameworkRule>,
    val dotnetAssemblyStore: DotnetAssemblyStore?,
) {
    public companion object {
        public val EMPTY: FrameworkData = FrameworkData(1, emptyList(), null)
    }
}

/**
 * One way to recognise a framework. [markers] (entry globs) and [classMarkers] (prefixes of class names the DEX files
 * define) detect it; [codeEntries] are its code-bearing entries (not analysed). With [codeRequiresMarker] the code
 * entries count only when a marker of this rule is present (Capacitor `public/`). With [labelRequiresMarker] they always
 * count as code, but name the framework only when a marker is present (`assets/www/` of a native app).
 */
@Serializable
public data class FrameworkRule(
    val framework: Framework,
    val name: String,
    val markers: List<String> = emptyList(),
    val codeEntries: List<String> = emptyList(),
    val codeRequiresMarker: Boolean = false,
    val classMarkers: List<String> = emptyList(),
    val labelRequiresMarker: Boolean = false,
    val source: String,
    val licence: String,
)

/** .NET for Android assembly stores (M0-11 Table F9-3); [magic] and [compressedMagic] as ASCII in file order. */
@Serializable
public data class DotnetAssemblyStore(
    val magic: String,
    val compressedMagic: String,
    /** File offset of the store inside the ELF wrapper (.NET 9 and 10), written in hex. */
    val elfPayloadOffset: String,
    val entries: List<DotnetStoreEntry>,
    val source: String,
    val licence: String,
) {
    /** [elfPayloadOffset] as a number (`0x4000` → 16384). */
    public val payloadOffset: Int get() = elfPayloadOffset.removePrefix("0x").toInt(HEX_RADIX)
}

private const val HEX_RADIX = 16

/**
 * A store layout: [container] `raw` (magic at offset 0), `elf-0x4000` (magic at the payload offset),
 * `elf-0x4000-or-symbol` (there, or anywhere in the file: the M0-11 fallback when the `_assembly_store` symbol is not
 * read) or `discrete` (one assembly per entry; the name decides).
 */
@Serializable
public data class DotnetStoreEntry(val glob: String, val container: String, val since: String) {
    public companion object {
        public const val RAW: String = "raw"
        public const val ELF_OFFSET: String = "elf-0x4000"
        public const val ELF_OFFSET_OR_SCAN: String = "elf-0x4000-or-symbol"
        public const val DISCRETE: String = "discrete"
        public val CONTAINERS: Set<String> = setOf(RAW, ELF_OFFSET, ELF_OFFSET_OR_SCAN, DISCRETE)
    }
}

/** Protocols enabled on devices [devices] (`24-25`, `29-34`, or open-ended `35+`). */
@Serializable
public data class TlsEnabledRange(val devices: String, val protocols: List<String>) {
    public val fromApi: Int get() = DEVICES.matchEntire(devices)?.groupValues?.get(1)?.toInt() ?: -1
    public val toApi: Int? get() = DEVICES.matchEntire(devices)?.let { m -> m.groupValues[2].takeIf { it.isNotEmpty() }?.toInt() }

    public companion object {
        /** `24-25` or `35+`. */
        public val DEVICES: Regex = Regex("^([0-9]{1,3})(?:-([0-9]{1,3})|\\+)$")
    }
}
