@file:UseSerializers(LocalDateIsoSerializer::class, InstantUtcSerializer::class, SortedMapSerializer::class)

package dev.cbomatic.api

import dev.cbomatic.api.ModelOrder.requireSortedDistinct
import java.time.LocalDate
import java.util.SortedMap
import kotlinx.serialization.Serializable
import kotlinx.serialization.UseSerializers

/** The scanned file (§6.1). */
@Serializable
public data class ScanSubject(
    val fileName: String,
    val sha256: String,
    val kind: InputKind,
    val platform: Platform,
    val appId: String?,
    val versionName: String?,
    val versionCode: Long?,
    val provenance: ArtefactProvenance,
    val sdkSubject: SdkSubject?,
    /** Set for an AAR or JAR: its name and version with where each came from. */
    val library: LibrarySubject? = null,
)

/** Name and version of a scanned library; [version] is null when nothing states it. */
@Serializable
public data class LibrarySubject(
    val name: String,
    val nameSource: String,
    val version: String?,
    val versionSource: String,
    /** The Maven `groupId`, only when name and version both come from the same `pom.properties`. */
    val group: String? = null,
    /** A version string read in the code of a known library that is this file itself; shown only when [version] is null. */
    val codeVersion: String? = null,
    /** The package name of an AAR's manifest; null for a JAR. */
    val manifestPackage: String? = null,
    /** The version the file itself states (`pom.properties`, else the manifest), also when [version] was declared. */
    val fileVersion: String? = null,
    val fileVersionSource: String? = null,
)

/**
 * Input text that can be written as UTF-8: half a surrogate pair becomes U+FFFD, and a cut to [max] code points never
 * splits a character. A lone half would make the result file of a finished scan unwritable.
 */
public fun String.wellFormed(max: Int = Int.MAX_VALUE): String {
    val out = StringBuilder()
    codePoints().limit(max.toLong()).forEach { out.appendCodePoint(if (it in Character.MIN_SURROGATE.code..Character.MAX_SURROGATE.code) 0xFFFD else it) }
    return out.toString()
}

/** A component: the app, an SDK, a library, a native library, a protector, the platform or unattributed code. */
@Serializable
public data class Component(
    val ref: String,
    val kind: ComponentKind,
    val name: String,
    val version: String?,
    val purl: String?,
    /** android, js or native. */
    val ecosystem: String?,
    val capabilities: List<String>,
) {
    init {
        requireSortedDistinct(capabilities, "capabilities")
    }
}

/** Identity of an asset: scheme version and canonical key (A.2). */
@Serializable
public data class AssetIdentity(val scheme: Int = 1, val key: String)

/** Where something was found: `container!/path`, symbol and byte offset. */
@Serializable
public data class Location(val file: String, val symbol: String?, val offset: Long?)

/** One place where an asset is used. Arguments are positional and not sorted. */
@Serializable
public data class Occurrence(
    val componentRef: String,
    val loc: Location,
    val sinkApi: String?,
    val resolvedArgs: List<ArgValue>,
    val analyzer: String,
    val confidence: Confidence,
    val usage: Usage,
    val reachable: Reachability = Reachability.UNKNOWN,
)

/** A cryptographic asset with its occurrences, status and rule hits. */
@Serializable
public data class Asset(
    val bomRef: String,
    /** Display name for every output ([AssetNames]), filled once by the merger; not sanitised. */
    val name: String,
    val identity: AssetIdentity,
    val type: AssetType,
    val props: CryptoProps,
    val relations: SortedMap<RelationKind, List<String>>,
    /** Sorted by [ModelOrder.occurrence]. */
    val occurrences: List<Occurrence>,
    val status: Status,
    val quantumStatus: QuantumStatus,
    val statusInheritedFrom: String?,
    val ruleHits: List<RuleHit>,
    val provenance: SortedMap<FieldPath, Provenance>,
    val unobservable: SortedMap<FieldPath, UnobservableReason>,
    val occurrencesOmitted: Int = 0,
    /**
     * Supplement values per field (§8.9). An observed value stays in [props]; a disagreeing declared value is kept here
     * with provenance `CONFLICT`, so both are kept (§6.1). Never holds secret material.
     */
    val declared: SortedMap<FieldPath, String> = sortedMapOf(),
    /**
     * C12: a certificate or key whose every place is a configuration in a library, a native library or a protector, and
     * none in compiled app code. It says where the material sits, not whether it is used.
     */
    val storedOnlyInLibraryOrNativeFiles: Boolean = false,
    /** F02b: what RSA means today; null for every other asset and for a library capability. */
    val rsaToday: RsaToday? = null,
    /** F02b: places of a PKCS#1 v1.5 cipher where the scan could not see whether RSA encrypts. */
    val rsaUseNotKnownAt: List<Occurrence> = emptyList(),
    /** How many more such places there are than [rsaUseNotKnownAt] lists (the occurrence cap). */
    val rsaUseNotKnownOmitted: Int = 0,
) {
    init {
        requireSortedDistinct(occurrences, ModelOrder.occurrence, "occurrences")
        requireSortedDistinct(ruleHits, ModelOrder.ruleHit, "ruleHits")
        relations.forEach { (kind, refs) -> requireSortedDistinct(refs, "relations[$kind]") }
    }
}

/** One rule that hit an asset or a component. */
@Serializable
public data class RuleHit(
    val ruleId: String,
    val severity: Severity,
    val actionOwner: ActionOwner,
    val message: String,
    val whatToDo: String,
    val cwe: List<String>,
    val sources: List<String>,
    /**
     * The places that prove this hit, when not every occurrence of the asset does (F02a); empty = all of them.
     * Evidence, owner and vendor action of the hit come from these.
     */
    val places: List<Occurrence> = emptyList(),
    val placesOmitted: Int = 0,
) {
    init {
        requireSortedDistinct(cwe, "cwe")
    }
}

/** One coverage signal (A.15 code), the level it forces, and the entries concerned. */
@Serializable
public data class CoverageSignal(val code: String, val detail: String, val affects: CoverageLevel?, val entries: List<String>) {
    init {
        requireSortedDistinct(entries, "entries")
    }
}

/** Coverage of the scan (§5.7). */
@Serializable
public data class Coverage(
    val level: CoverageLevel,
    val codeBytesAnalysed: Long,
    val codeBytesTotal: Long,
    val signals: List<CoverageSignal>,
    val notAnalysed: List<String>,
) {
    init {
        requireSortedDistinct(signals, ModelOrder.signal, "signals")
        requireSortedDistinct(notAnalysed, "notAnalysed")
    }
}

/** A unit that failed, hit a budget or was skipped: stable code and relative file paths only (§11.4). */
@Serializable
public data class AnalyzerDiagnostic(val analyzer: String, val code: String, val status: DiagnosticStatus, val affectedFiles: List<String>) {
    init {
        requireSortedDistinct(affectedFiles, "affectedFiles")
    }
}

/** Product facts reported by the platform analyzer (manifest). */
@Serializable
public data class ProductFacts(
    val appId: String?,
    val label: String?,
    val versionName: String?,
    val versionCode: Long?,
    val minSdk: Int?,
    val targetSdk: Int?,
    val debuggable: Boolean?,
    val isSplit: Boolean?,
    /**
     * Packages owned by the app (§5.8 `APP`): manifest package, the same without a `.debug` suffix, and the packages of
     * the `Application` and launcher-activity classes (namespace ≠ applicationId). Sorted, distinct.
     */
    val appPackages: List<String> = emptyList(),
    /** Set for an AAR or JAR only; then every app field above is null. */
    val library: LibraryMetadata? = null,
)

/** What an AAR or JAR says about itself (Maven data and text manifest). */
@Serializable
public data class LibraryMetadata(
    /** `artifactId` and `version` of the only `pom.properties` of the main jar. */
    val pomName: String?,
    val pomVersion: String?,
    val manifestPackage: String?,
    val manifestVersionName: String?,
    /** `libs/<name>.jar` container to its Maven `artifactId`, where it has one. */
    val jarNames: SortedMap<String, String>,
    /** Known libraries that all classes of the main jar belong to: the file is that library itself. Sorted. */
    val ownLibraries: List<String> = emptyList(),
    /** `groupId` of the same `pom.properties` as [pomName]. */
    val pomGroup: String? = null,
)

/** Tool version, rule pack and data dates written into every output. */
@Serializable
public data class ToolInfo(
    val version: String,
    val sha256: String?,
    val rulePack: PackRef,
    val pinDbDate: LocalDate,
    val registryLastUpdated: LocalDate,
    val identityScheme: Int = 1,
)

/** Rule pack identity and dates. */
@Serializable
public data class PackRef(val id: String, val version: String, val date: LocalDate, val reviewBy: LocalDate, val custom: Boolean)

/** Facts about this run: evaluation date, options, determinism, exit code and reasons. */
@Serializable
public data class RunInfo(
    val asOf: LocalDate,
    val effectiveOptions: SortedMap<String, String>,
    val nonDefaultOptions: List<String>,
    val supplementSha256: String?,
    val deterministic: Boolean,
    val scanComplete: Boolean,
    val exitCode: Int,
    val exitReasons: List<String>,
    val warnings: List<String>,
) {
    init {
        requireSortedDistinct(nonDefaultOptions, "nonDefaultOptions")
    }
}

/** SDK-in-host mode (§5.8): subject packages and the SDK's name and version. */
@Serializable
public data class SdkSubject(val packages: List<String>, val only: Boolean, val name: String?, val version: String?) {
    init {
        requireSortedDistinct(packages, "packages")
    }
}

/** Artefact provenance for later binding (§6.3). */
@Serializable
public data class ArtefactProvenance(
    val fileSha256: String,
    val entryHashes: SortedMap<String, String>,
    val signerCerts: List<SignerCertRef>,
    val appSigningCertSha256: String?,
    /** shipped, pre-protection, pre-play or unknown. */
    val artefactRole: String,
) {
    init {
        requireSortedDistinct(signerCerts, ModelOrder.signerCert, "signerCerts")
    }
}

/** A signer certificate fingerprint and its role. */
@Serializable
public data class SignerCertRef(val sha256: String, val role: CertRole)

/** The complete result of a scan. */
@Serializable
public data class Inventory(
    val subject: ScanSubject,
    val components: List<Component>,
    val assets: List<Asset>,
    val componentNotes: List<ComponentNote>,
    val coverage: Coverage,
    val diagnostics: List<AnalyzerDiagnostic>,
    val toolInfo: ToolInfo,
    val runInfo: RunInfo,
) {
    init {
        requireSortedDistinct(components, ModelOrder.component, "components")
        requireSortedDistinct(assets, ModelOrder.asset, "assets")
        requireSortedDistinct(componentNotes, ModelOrder.componentNote, "componentNotes")
        requireSortedDistinct(diagnostics, ModelOrder.diagnostic, "diagnostics")
    }
}

/** A rule hit on a component (library notes, §7.1). */
@Serializable
public data class ComponentNote(val componentRef: String, val hit: RuleHit)
