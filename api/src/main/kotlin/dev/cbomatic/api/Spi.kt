@file:UseSerializers(LocalDateIsoSerializer::class)

package dev.cbomatic.api

import java.io.InputStream
import java.io.OutputStream
import java.time.LocalDate
import kotlin.reflect.KClass
import kotlinx.serialization.Serializable
import kotlinx.serialization.UseSerializers

/** Key of a fact one analyzer publishes and others read; declared next to its producer (A.1). */
@ExperimentalCbomaticApi
public class FactKey<T : Any>(public val name: String, public val type: KClass<T>) {
    override fun equals(other: Any?): Boolean = other is FactKey<*> && other.name == name && other.type == type
    override fun hashCode(): Int = name.hashCode() * 31 + type.hashCode()
    override fun toString(): String = "FactKey($name)"
}

/** An analyzer: splits an artefact into work units and turns each unit into raw findings (§4.2). */
@ExperimentalCbomaticApi
public interface Analyzer {
    /** dex, manifest, signing, material, native or coverage. */
    public val id: String
    public val version: Int
    public val platforms: Set<Platform>

    /** Producers of these facts run in an earlier phase. */
    public val requires: Set<FactKey<*>>
    public val produces: Set<FactKey<*>>
    public fun accepts(a: ArtifactView): Boolean

    /** Cheap: names and sizes only. */
    public fun units(a: ArtifactView, ctx: AnalysisContext): List<WorkUnit>
    public fun analyze(unit: WorkUnit, a: ArtifactView, ctx: AnalysisContext): AnalyzerResult
}

/**
 * What the ingest check of an installed split set needs from one APK (§4.6): manifest identity, the split types it
 * declares or requires, and its signer certificates. Read by the Android analyzers, found by the engine through
 * `ServiceLoader` ([SplitPieceInspector]); the engine itself parses no manifest.
 */
@ExperimentalCbomaticApi
public data class SplitPieceIdentity(
    val packageName: String,
    val versionCode: Long?,
    /** Manifest `split`; null for the base APK. */
    val split: String?,
    /** Base manifest `android:requiredSplitTypes`, sorted. */
    val requiredSplitTypes: List<String>,
    /** `android:splitTypes`: the types this APK provides, sorted. */
    val splitTypes: List<String>,
    /** Meta-data `com.android.vending.splits.required` is true. */
    val playSplitsRequired: Boolean,
    /** SHA-256 (lower-case hex) of every signer certificate (v2/v3 signers, else v1), sorted; empty when unsigned. */
    val signerCertSha256: List<String>,
)

/** Reads the [SplitPieceIdentity] of one APK; the Android analyzers provide it (`META-INF/services`). */
@ExperimentalCbomaticApi
public fun interface SplitPieceInspector {
    /** [view] is one APK (container ""); null when its manifest cannot be read. Never throws for bad input. */
    public fun inspect(view: ArtifactView, limits: Limits): SplitPieceIdentity?
}

/** The unit of isolation, spooling, budgets and parallelism: one DEX file, one entry or one group of entries. */
@ExperimentalCbomaticApi
@Serializable
public data class WorkUnit(
    val analyzerId: String,
    /** "base/classes2.dex" or "*". */
    val key: String,
    val entries: List<EntryRef>,
    val weightBytes: Long,
)

/** What one unit produced. */
@ExperimentalCbomaticApi
@Serializable
public data class AnalyzerResult(
    val findings: List<RawFinding>,
    val coverageSignals: List<CoverageSignal>,
    val diagnostics: List<AnalyzerDiagnostic>,
    val product: ProductFacts? = null,
    /** `CBM-W…` lines for stdout and the report header (§9.2); the engine sorts and deduplicates them. */
    val warnings: List<String> = emptyList(),
    /** What the coverage analyzer measured (§5.7); the engine turns it into the level. Only that analyzer sets it. */
    val coverageEvidence: CoverageEvidence? = null,
)

/** Read-only view of the input artefact; reads are bounded by the limits and count inflated bytes. */
@ExperimentalCbomaticApi
public interface ArtifactView {
    public val kind: InputKind
    public val fileName: String
    public val sha256: String

    /** "" = top level; "base-master.apk"; "base/" for AAB modules. */
    public val containers: List<String>

    /** Sorted by (container, path). */
    public fun entries(): List<EntryRef>
    public fun open(e: EntryRef): InputStream
    public fun bytes(e: EntryRef, max: Long): ByteArray

    /**
     * Size of the raw bytes of [container] (the top-level APK, or an inner APK of an `.apks`); null when the container
     * has no bytes of its own (AAB module folders) or is unknown. Needed for the APK Signing Block, which is not a zip
     * entry (§5.4; owner, 19 Dec 2026).
     */
    public fun rawSize(container: String): Long? = null

    /**
     * Reads up to [len] raw bytes of [container] at [offset] into [dst] from [off]; returns the count, or -1 at the end.
     * Raw reads inflate nothing, so no inflation limit applies; callers bound their own reads by [rawSize].
     */
    public fun readRaw(container: String, offset: Long, dst: ByteArray, off: Int, len: Int): Int =
        throw UnsupportedOperationException("no raw bytes")

    /**
     * What the ZIP in [e] lists, read within the nested-archive limits (§4.6, §4.7); none of its entries is read.
     * Null when this view opens no archives; [java.io.IOException] when no list can be read at all.
     */
    public fun list(e: EntryRef): Listing? = null
}

/** The names that could be read of a packed file; not [whole] when records are or may be missing. */
@ExperimentalCbomaticApi
public data class Listing(val entries: List<ListedEntry>, val whole: Boolean)

/** A name in the list of a packed file ([ArtifactView.list]) and its stated size, held to [boundedSize]. */
@ExperimentalCbomaticApi
public data class ListedEntry(val name: String, val size: Long)

/** The most bytes that deflate makes out of one packed byte. */
private const val MAX_DEFLATE_RATIO = 1032L

/** The most bytes [packed] bytes can unpack to; [Long.MAX_VALUE] where that does not fit. */
public fun maxUnpacked(packed: Long): Long = if (packed > Long.MAX_VALUE / MAX_DEFLATE_RATIO) Long.MAX_VALUE else packed * MAX_DEFLATE_RATIO

/**
 * A size as an archive states it, which nothing has checked, held between the [packed] bytes it has in the archive and
 * what deflate can make of them.
 */
public fun boundedSize(stated: Long, packed: Long): Long = stated.coerceIn(packed, maxUnpacked(packed))

/** One zip entry of the artefact. */
@ExperimentalCbomaticApi
@Serializable
public data class EntryRef(
    val container: String,
    val path: String,
    val size: Long,
    val compressedSize: Long,
    val method: Int,
    val crc32: Long,
) {
    /** `path`; `base/path` in an AAB module (folder container); `container!/path` inside a nested archive. */
    val display: String get() = when {
        container.isEmpty() -> path
        container.endsWith("/") -> container + path
        else -> "$container!/$path"
    }
}

/** Everything an analyzer may use while it runs (A.1). */
@ExperimentalCbomaticApi
public interface AnalysisContext {
    public val toolInfo: ToolInfo
    public val options: AnalysisOptions
    public val limits: Limits
    public val budgets: Budgets
    public val objectLimits: ObjectLimits
    public val thresholds: Thresholds
    public val asOf: LocalDate

    /** Appendix A.16 knowledge data (library markers, protector names, hash allowlist). */
    public val knowledge: Knowledge

    /**
     * Counts [cost] units of [kind] work for the current unit; throws [BudgetExceeded] once the unit's budget for
     * that kind is used up (A.5). Per-method and per-object budgets use a [WorkCounter] instead and never fail a unit.
     */
    public fun checkpoint(kind: BudgetKind, cost: Long = 1)

    /** Read-only after the producing phase ends. The first value in (analyzer, unit) order. */
    public fun <T : Any> fact(key: FactKey<T>): T?

    /** Every published value of [key], in (analyzer, unit) order (one `DexFacts` per DEX file). */
    public fun <T : Any> facts(key: FactKey<T>): List<T>

    /** Only keys in `produces`; merged per unit (key → list). */
    public fun <T : Any> publish(key: FactKey<T>, value: T)

    /** Codes and relative paths only (§11.4). */
    public val log: DiagnosticLog
}

/** Records diagnostics as a stable code plus a relative entry path; never exception text (§11.4). */
@ExperimentalCbomaticApi
public interface DiagnosticLog {
    public fun record(code: String, entry: String?)
}

/** Scan options that analyzers read (§5.8 SDK-in-host mode, §4.6, §6.3). */
@ExperimentalCbomaticApi
@Serializable
public data class AnalysisOptions(
    val subjectPackages: List<String>,
    val subjectOnly: Boolean,
    val forceAnomalous: Boolean,
    /** shipped, pre-protection, pre-play or unknown. */
    val artefactRole: String,
    val appSigningCertSha256: String?,
)

/** Input limits of §4.7. Values come from `defaults.yaml` and the CLI, never from code. */
@ExperimentalCbomaticApi
@Serializable
public data class Limits(
    val maxInflatedBytes: Long,
    val maxEntryBytes: Long,
    val maxDexBytes: Long,
    val maxCompressionRatio: Int,
    val maxEntries: Int,
    val maxDepth: Int,
    val maxPbMessages: Long,
    val maxPoolStrings: Long,
    val maxCertBytes: Int,
    val maxCertExtensions: Int,
    val maxRsaModulusBits: Int,
    val maxRsaPublicExponent: Long,
    /** Pairs of equal strings over all string pools of one AXML or resource-table file. */
    val maxEqualStringPairs: Long,
    /** Entries of one resource table; three empty slots count as one entry. */
    val maxTableEntries: Long,
)

/** Work budgets of Appendix A.5. Values come from `defaults.yaml`, never from code. */
@ExperimentalCbomaticApi
@Serializable
public data class Budgets(
    val dexInstructionsPerUnit: Long,
    val constStepsPerMethod: Long,
    val fixpointPassesPerMethod: Int,
    val asn1NodesPerObject: Long,
    val asn1NodesPerUnit: Long,
    val pbMessagesPerFile: Long,
    val materialBytesPerEntry: Long,
    val findingsPerScan: Int,
    val stringsPerPool: Long,
    val elfLoadBytesPerElf: Long,
    val trustManagerInstructionsPerMethod: Int,
    /** Spool total size; above it the child stops scheduling units (A.5, Appendix I #29). */
    val spoolBytesTotal: Long,
    /** A unit reserves `weightBytes × unitMemoryFactor` of the child heap before it runs (§4.6 memory semaphore). */
    val unitMemoryFactor: Int,
)

/** Data analyzers read from `defaults.yaml` (`thresholds:`, `androidDefaults:`, `nscDefaults:`); not user options. */
@ExperimentalCbomaticApi
@Serializable
public data class Thresholds(
    /** Shannon entropy (bits per character) from which a string counts as high-entropy (DexFacts string stats). */
    val stringHighEntropyBits: Double,
    /** Strings shorter than this are not counted in the string stats. */
    val stringStatsMinLength: Int,
    /** Android platform defaults (§5.1.5, M0-09). */
    val android: AndroidDefaults,
    /** NSC and platform TLS defaults (A.19, M0-10). */
    val nsc: NscDefaults,
    /** Coverage-level thresholds of A.15 (`defaults.yaml` `coverage:`). */
    val coverage: CoverageThresholds,
    /** How the class files of an AAR or JAR are converted (`defaults.yaml` `library:`). */
    val library: LibraryThresholds,
)

/** D8 settings for library input; the bounds keep one bad jar from running for hours. */
@ExperimentalCbomaticApi
@Serializable
public data class LibraryThresholds(
    val minApi: Int,
    /** Whole-jar retries after D8 names bad classes, before the jar is halved. */
    val retries: Int,
    /** D8 runs per jar. */
    val runs: Int,
    /** D8 is given at most this many times a jar's class bytes. */
    val inputFactor: Int,
    /** Class bytes of one jar that are read; the classes after that are not analysed. */
    val classBytesPerJar: Long,
)

/**
 * The A.15 coverage numbers (`defaults.yaml` `coverage:`; calibrated at M5). Shares are compared in integer arithmetic:
 * basis points for the code-bytes share, whole percent for the obfuscation shares.
 */
@ExperimentalCbomaticApi
@Serializable
public data class CoverageThresholds(
    /** Code-bytes share below this (basis points) → MINIMAL. */
    val codeShareMinimalBelowBp: Long,
    /** Code-bytes share below this (basis points) → REDUCED. */
    val codeShareReducedBelowBp: Long,
    /**
     * A named or generic protector, or missing manifest classes plus a protector signal: fewer CALLED occurrences than this
     * in non-library DEX → MINIMAL.
     */
    val protectorMinCalled: Int,
    /** `MANIFEST-CLASSES-MISSING`: more than this share (basis points) of the manifest classes that need code missing → MINIMAL. */
    val manifestMissingMinimalAboveBp: Long,
    /** `HIGH-ENTROPY-ASSET`: entries strictly larger than this many bytes. */
    val highEntropyAssetMinBytes: Long,
    /** `HIGH-ENTROPY-ASSET`: entropy is measured over at most this many leading bytes. */
    val highEntropyWindowBytes: Int,
    /** `HIGH-ENTROPY-ASSET`: Shannon entropy (bits per byte) at or above this. */
    val highEntropyAssetBits: Double,
    /** `OBF-STRINGS`: strings of at least this many characters with no space are counted. */
    val obfStringMinLength: Int,
    /** `OBF-STRINGS`: a counted string is high-entropy at or above this many bits per character. */
    val obfStringEntropyBits: Double,
    /** `OBF-STRINGS`: more than this percentage of counted strings high-entropy. */
    val obfStringSharePercent: Int,
    /** `OBF-DECRYPTOR`: at least this many call sites of one decryptor-shaped method. */
    val obfDecryptorMinSites: Int,
    /** `OBF-DECRYPTOR`: and at least this percentage of the non-library methods that contain `const-string`. */
    val obfDecryptorSharePercent: Int,
    /** `OBF-REFLECTION`: at least this many reflection call sites per 1 000 non-library methods. */
    val obfReflectionPerThousandMethods: Int,
)

/** The per-unit work budgets of A.5; a hit discards the unit with `BUDGET_EXCEEDED`. */
public enum class BudgetKind {
    /** [Budgets.dexInstructionsPerUnit]. */
    DEX_INSTRUCTIONS,

    /** [Budgets.asn1NodesPerUnit]. */
    ASN1_NODES,

    /** [Budgets.pbMessagesPerFile]; a protobuf unit is one file. */
    PB_MESSAGES,

    /** [Budgets.stringsPerPool]; a DEX unit has one string pool (a 041 container shares one). */
    POOL_STRINGS,
}

/**
 * A local work counter for budgets that do not fail a unit (constant-tracking steps and fixpoint passes per method,
 * ASN.1 nodes per object, trust-manager instructions per method; A.5). Not thread-safe; one per method or object.
 */
public class WorkCounter(public val limit: Long) {
    public var used: Long = 0
        private set

    /** True once [used] went above [limit]. */
    public val exhausted: Boolean get() = used > limit

    /** Adds [cost]; returns false when the budget is now used up, so the caller stops and records its counter. */
    public fun add(cost: Long = 1): Boolean {
        used += cost
        return used <= limit
    }
}

/** Object-count limits of A.5. Values come from `defaults.yaml`, never from code. */
@ExperimentalCbomaticApi
@Serializable
public data class ObjectLimits(
    /** Above it the unit is discarded with `BUDGET_EXCEEDED`. */
    val rawFindingsPerUnit: Int,
    val occurrencesPerAsset: Int,
    val assetsPerInventory: Int,
    val componentsPerInventory: Int,
    val certificatesPerEntry: Int,
    val nestedArchivesTotal: Int,
    /** Above it the rest are counted, not kept. */
    val diagnosticsTotal: Int,
)

/** Context handed to an output writer. */
@ExperimentalCbomaticApi
public interface WriteContext {
    /** True under `--reproducible`. */
    public val deterministic: Boolean
    public val log: DiagnosticLog
}

/** Writes one output file of the result tree. */
@ExperimentalCbomaticApi
public interface OutputWriter {
    /** The `--format` token. */
    public val formatId: String

    /** e.g. "submission/cbom.cdx.json". */
    public val relativePath: String
    public fun write(inv: Inventory, ctx: WriteContext, out: OutputStream)
}

/** Source of rule packs. */
@ExperimentalCbomaticApi
public interface PolicyPackSource {
    public fun packIds(): List<String>
    public fun open(id: String): InputStream
}
