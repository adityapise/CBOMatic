package dev.cbomatic.engine.runner

import dev.cbomatic.api.AnalysisOptions
import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.api.ArtefactProvenance
import dev.cbomatic.api.Asset
import dev.cbomatic.api.CbomaticInternalException
import dev.cbomatic.api.CertRole
import dev.cbomatic.api.CertificateProps
import dev.cbomatic.api.CodeMeanings
import dev.cbomatic.api.Coverage
import dev.cbomatic.api.CoverageEvidence
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageNotes
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.InputFact
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.LibraryFound
import dev.cbomatic.api.ModelOrder
import dev.cbomatic.api.ModelOrder.sortedDistinct
import dev.cbomatic.api.ObjectLimits
import dev.cbomatic.api.OutputRequest
import dev.cbomatic.api.OutputSuite
import dev.cbomatic.api.ProductFacts
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.RuleDeadline
import dev.cbomatic.api.RunInfo
import dev.cbomatic.api.ScanSubject
import dev.cbomatic.api.SdkSubject
import dev.cbomatic.api.SignerCertRef
import dev.cbomatic.api.Thresholds
import dev.cbomatic.api.ToolInfo
import dev.cbomatic.api.TopActionRef
import dev.cbomatic.engine.attribute.LibraryOwners
import dev.cbomatic.engine.ingest.IngestCodes
import dev.cbomatic.engine.knowledge.KnowledgeLoader
import dev.cbomatic.engine.merge.MergeSubject
import dev.cbomatic.engine.normalise.Normaliser
import dev.cbomatic.engine.normalise.Registry
import dev.cbomatic.engine.policy.InventoryPipeline
import dev.cbomatic.engine.policy.LibraryWording
import dev.cbomatic.engine.policy.LoadedPack
import dev.cbomatic.engine.policy.PipelineInput
import dev.cbomatic.engine.policy.PolicyDefaults
import dev.cbomatic.engine.policy.RuleYamlLoader
import dev.cbomatic.engine.supplement.Supplement
import java.nio.file.Files
import java.nio.file.Path
import java.time.Instant
import java.time.LocalDate
import java.util.PriorityQueue
import java.util.ServiceLoader
import java.util.SortedMap

/** The planned unit some findings came from; it makes the findings cap independent of the order units finish in. */
public data class FindingSource(val analyzerId: String, val unitKey: String)

/**
 * Collects unit results, up to the findings cap (A.5). Above the cap the first [findingsCap] findings in a fixed order
 * are kept: library detections and input facts (owners and input rules depend on them), then by location as the merger
 * sorts occurrences (file, symbol, offset), then by unit and by position in the unit. So a certificate stays next to its
 * signature algorithm, and the result does not depend on `--jobs` or on who collects (child or parent).
 */
public class ResultCollector(private val findingsCap: Int, private val diagnosticsCap: Int) {
    private class Kept(val finding: RawFinding, val source: FindingSource, val index: Int)

    /** Arrival order while everything fits; then [overflow] takes over. */
    private val kept = mutableListOf<Kept>()

    /** The kept findings once the cap was exceeded, the last one in [KEEP_ORDER] at the head. */
    private var overflow: PriorityQueue<Kept>? = null
    private val diagnosticsList = mutableListOf<AnalyzerDiagnostic>()
    private val signalsList = mutableListOf<CoverageSignal>()
    private val warningsSet = sortedSetOf<String>()

    /** Analyzer warnings (`CBM-W001`, `CBM-W004`, …), sorted and deduplicated. */
    public val warnings: List<String> get() = warningsSet.toList()

    public fun addWarnings(items: List<String>) {
        warningsSet += items
    }

    /** Findings beyond the cap; they are counted, not kept. */
    public var findingsDropped: Long = 0
        private set

    /**
     * The kept findings: in arrival order, or in the cap's order when some were dropped. They are handed over: the
     * collector forgets them (not the counts), so that the caller alone decides how long they stay in the heap.
     */
    public fun takeFindings(): MutableList<RawFinding> {
        val out = (overflow?.sortedWith(KEEP_ORDER) ?: kept).mapTo(ArrayList(kept.size)) { it.finding }
        kept.clear()
        overflow = null
        return out
    }

    /** The first [diagnosticsCap] diagnostics in sort order (A.5); the rest are counted in [diagnosticsDropped]. */
    public val diagnostics: List<AnalyzerDiagnostic> get() = diagnosticsList.sortedDistinct(ModelOrder.diagnostic).take(diagnosticsCap)

    public val diagnosticsDropped: Int get() = maxOf(diagnosticsList.sortedDistinct(ModelOrder.diagnostic).size - diagnosticsCap, 0)
    public val signals: List<CoverageSignal> get() = signalsList.sortedDistinct(ModelOrder.signal)

    /** Adds the findings of one unit; above the cap the last ones in the fixed order are dropped and counted. */
    public fun addFindings(items: List<RawFinding>, source: FindingSource) {
        items.forEachIndexed { i, f ->
            val k = Kept(f, source, i)
            val queue = overflow
            when {
                queue != null -> {
                    queue += k
                    queue.poll()
                    findingsDropped++
                }
                kept.size < findingsCap -> kept += k
                else -> {
                    overflow = PriorityQueue(KEEP_ORDER.reversed()).apply {
                        addAll(kept)
                        add(k)
                        poll()
                    }
                    kept.clear()
                    findingsDropped++
                }
            }
        }
    }

    public fun addDiagnostics(items: List<AnalyzerDiagnostic>) {
        diagnosticsList += items
    }

    public fun addSignals(items: List<CoverageSignal>) {
        signalsList += items
    }

    /** The coverage analyzer's measurement (§5.7); one per scan, the first one wins. */
    public var coverageEvidence: CoverageEvidence? = null
        private set

    public fun addEvidence(e: CoverageEvidence?) {
        if (coverageEvidence == null) coverageEvidence = e
    }

    /** Manifest facts (only the manifest analyzer sets them); the first one wins. */
    public var product: ProductFacts? = null
        private set

    public fun addProduct(p: ProductFacts?) {
        if (product == null) product = p
    }

    /** Every result part of one unit. */
    public fun addResult(r: AnalyzerResult, source: FindingSource) {
        addDiagnostics(r.diagnostics)
        addSignals(r.coverageSignals)
        addWarnings(r.warnings)
        addEvidence(r.coverageEvidence)
        addProduct(r.product)
        addFindings(r.findings, source)
    }

    private companion object {
        val KEEP_ORDER: Comparator<Kept> = compareBy<Kept> { if (it.finding is LibraryFound || it.finding is InputFact) 0 else 1 }
            .thenBy(nullsFirst<String>()) { it.finding.loc.file }
            .thenBy(nullsFirst<String>()) { it.finding.loc.symbol }
            .thenBy(nullsFirst<Long>()) { it.finding.loc.offset }
            .thenBy { it.source.analyzerId }
            .thenBy { it.source.unitKey }
            .thenBy { it.index }
    }
}

/** Monotonic marks of one run (for `summary.json` `durationsMs`, default mode only). */
public data class RunTimings(val startNanos: Long, val ingestDoneNanos: Long, val analyzersDoneNanos: Long)

/** What the tail needs to write the outputs of a run. */
public data class TailInput(
    val fileName: String,
    val inputSha256: String,
    /** null when ingest stopped before the kind was known. */
    val inputKind: InputKind?,
    val asOf: LocalDate,
    val toolInfo: ToolInfo,
    val results: ResultCollector,
    val scanComplete: Boolean,
    val deterministic: Boolean,
    val gates: ExitGates,
    val warnings: List<String>,
    val nonDefaultOptions: List<String>,
    val effectiveOptions: SortedMap<String, String>,
    val objectLimits: ObjectLimits,
    val thresholds: Thresholds,
    /** The computed coverage (§5.7). */
    val coverage: Coverage,
    /** `--force-anomalous` was needed (CBOM `cbomatic:anomalousInput`). */
    val anomalousInput: Boolean = false,
    /** Run start from `RunClock` (default mode only). */
    val timestamp: Instant? = null,
    /** Run date for the disclaimer (default mode only). */
    val runDate: LocalDate? = null,
    val timings: RunTimings? = null,
    /** The loaded `--supplement` (§8.9); its SHA-256 goes into `RunInfo.supplementSha256`. */
    val supplement: Supplement? = null,
    /** `--policy <path>`; null = the pack named by the `policy` option (default: the bundled pack). */
    val policyPath: Path? = null,
    /** Installed split set: piece file name → SHA-256 (CBOM file components, `summary.json` `input.pieces`). */
    val pieceSha256: SortedMap<String, String> = sortedMapOf(),
)

/**
 * The exit decision of the run, the stdout line up to `exit <code>` (null when no writer exists), the run's warnings
 * and the app id / version name (for the CLI's `--bundle` zip name).
 */
public data class TailResult(
    val exitCode: Int,
    val exitReasons: List<String>,
    val resultLine: String?,
    val warnings: List<String> = emptyList(),
    val appId: String? = null,
    val versionName: String? = null,
    val versionCode: Long? = null,
    /** The input's `scanComplete`, but false when assets were dropped above the asset cap (A.5). */
    val scanComplete: Boolean = false,
    /** The input is an AAR or JAR: the CLI words the exit line for a library. */
    val library: Boolean = false,
)

/** Normaliser → policy → exit decision → writers, as seen by the runner (§4 diagram). */
public interface PipelineTail {
    /** Paths (relative to the output folder) this tail writes; the fallback deletes them first (A.5 step 1). */
    public val ownedFiles: List<String>

    public fun write(input: TailInput, outDir: Path): TailResult
}

/** Shared output paths of the runner. */
public object OutputPaths {
    /** Written by the writers, and alone after `PARENT_FALLBACK_FAILED` (§4.4). */
    public const val SUMMARY: String = "internal/summary.json"
    public const val README: String = "READ-ME-FIRST.txt"
}

/**
 * The real tail (item 21): runs [InventoryPipeline] over the collected findings, decides the exit code (A.6, with the
 * rule-hit severities for `--fail-on`), builds the [dev.cbomatic.api.Inventory] and hands it to the [OutputSuite]
 * found with `ServiceLoader` (`:outputs`; the engine never depends on it, §4.1). Each file is written to a temporary
 * name and renamed. Used by the child on the normal path and by the parent fallback.
 */
public class OutputPipelineTail(
    private val clock: RunClock = RunClock(),
    private val suites: () -> List<OutputSuite> = { ServiceLoader.load(OutputSuite::class.java).toList().sortedBy { it.javaClass.name } },
    private val files: AtomicFileWriter = AtomicFileWriter(),
) : PipelineTail {
    private val suite: OutputSuite? by lazy { suites().firstOrNull() }

    override val ownedFiles: List<String> get() = suite?.ownedFiles ?: listOf(OutputPaths.SUMMARY, OutputPaths.README)

    override fun write(input: TailInput, outDir: Path): TailResult {
        val writers = suite ?: throw CbomaticInternalException("CBM-E000", "no output writers on the class path")
        val kind = input.inputKind ?: InputKind.UNDETERMINED
        // Options that only make sense for an app are dropped for a library, and the run says so.
        val ignored = if (kind.isLibrary) APP_ONLY_OPTIONS.filter { key -> input.effectiveOptions[key].let { it != null && it != "false" } } else emptyList()
        val opts = if (kind.isLibrary) (input.effectiveOptions - APP_ONLY_OPTIONS.toSet()).toSortedMap() else input.effectiveOptions
        val loaded = input.policyPath?.let { RuleYamlLoader.fromPath(it) } ?: loadPack(opts[OptionKeys.POLICY])
        val pack = if (kind.isLibrary) LibraryWording.apply(loaded) else loaded
        val pipeline = InventoryPipeline(
            KnowledgeLoader.bundled(), Normaliser(Registry.bundled(), input.thresholds.android), pack, PolicyDefaults.bundled(),
            input.objectLimits.occurrencesPerAsset, input.objectLimits.assetsPerInventory, input.objectLimits.componentsPerInventory,
        )
        val product = input.results.product
        val options = OptionKeys.analysisOptions(opts)
        val findings = input.results.takeFindings()
        val library = if (kind.isLibrary) LibrarySubjects.resolve(opts, product?.library, input.fileName) else null
        val owners = library?.let { LibraryOwners(it.name, it.version, product?.library?.jarNames.orEmpty(), product?.library?.ownLibraries.orEmpty()) }
        // Read before the run, which drops the findings.
        val libraryFound = findings.filterIsInstance<LibraryFound>()
        val ownNotes = ownLibraryNotes(owners, libraryFound)
        val out = pipeline.run(
            PipelineInput(
                findings = findings,
                signals = input.results.signals,
                product = product,
                options = options,
                subject = MergeSubject(library?.name ?: product?.appId, library?.version ?: product?.versionName, input.fileName, library != null),
                library = owners,
                asOf = input.asOf,
                pinDbDate = input.toolInfo.pinDbDate,
                includeCapabilities = opts[OptionKeys.INCLUDE_CAPABILITIES].toBoolean(),
                supplement = input.supplement,
                onCollected = findings::clear,
                allPlacesSeen = input.scanComplete && input.results.findingsDropped == 0L,
            ),
        )
        val caps = listOf(Cap(ASSET_CAP, "asset", out.assetsDropped), Cap(COMPONENT_CAP, "component", out.componentsDropped)).filter { it.dropped > 0 }
        val computed = if (caps.isEmpty()) input.coverage else capCoverage(input, caps)
        val coverage = if (library == null) computed else withNotes(withSuppressed(computed, out.suppressedRuntimeCalls), ownNotes)
        val findingsDropped = input.results.findingsDropped
        val scanComplete = input.scanComplete && caps.isEmpty() && findingsDropped == 0L
        val diagnostics = input.results.diagnostics
        val decision = ExitCodeDecider.decide(
            ExitInput(
                scanComplete = scanComplete, diagnostics = diagnostics, coverage = coverage.level,
                failOnCoverage = input.gates.failOnCoverage, failOn = input.gates.failOn, hitSeverities = out.hitSeverities,
                allowPartial = input.gates.allowPartial,
            ),
        )
        val runWarnings = buildList {
            if (caps.isEmpty()) addAll(input.warnings) else addAll(input.warnings - CoverageNotes.w003(input.coverage).toSet() + CoverageNotes.w003(coverage))
            if (findingsDropped > 0) add(capWarning(findingsDropped, "finding"))
            caps.forEach { add(capWarning(it.dropped.toLong(), it.noun)) }
        }
        val worded = if (!kind.isLibrary) {
            runWarnings
        } else {
            runWarnings.map { CodeMeanings.forLibrary(it) } + listOfNotNull(
                ignored.takeIf { it.isNotEmpty() }?.let { names -> CodeMeanings.line("CBM-W012", names.joinToString(", ") { "--$it" }) },
            )
        }
        val warnings = (worded + out.warnings).distinct().sorted()
        val subject = ScanSubject(
            fileName = input.fileName,
            sha256 = input.inputSha256,
            kind = kind,
            platform = kind.platform,
            appId = product?.appId,
            versionName = library?.version ?: product?.versionName,
            versionCode = product?.versionCode,
            provenance = ArtefactProvenance(input.inputSha256, input.pieceSha256, signerCerts(out.assets), options.appSigningCertSha256, options.artefactRole),
            sdkSubject = sdkSubject(opts, options),
            library = library?.let { l ->
                if (l.version != null) l else l.copy(codeVersion = ownVersion(owners, libraryFound))
            },
        )
        val tool = input.toolInfo.copy(rulePack = pack.ref)
        val run = RunInfo(
            input.asOf, opts, input.nonDefaultOptions, input.supplement?.sha256, input.deterministic, scanComplete, decision.code, decision.reasons, warnings,
        )
        val inv = out.inventory(subject, coverage, diagnostics, tool, run)
        val reproducible = opts[OptionKeys.REPRODUCIBLE].toBoolean()
        val writersStart = clock.nanos()
        val request = OutputRequest(
            formats = OptionKeys.formats(opts[OptionKeys.FORMAT]),
            reproducible = reproducible,
            timestamp = input.timestamp.takeUnless { reproducible },
            runDate = input.runDate.takeUnless { reproducible },
            appLabel = product?.label,
            anomalousInput = input.anomalousInput,
            orphanedSupplementRefs = out.orphanedSupplementRefs,
            topActions = out.topActions.map { TopActionRef(it.bomRef, it.hit) },
            deadlines = deadlines(pack, out.assets.flatMap { a -> a.ruleHits.map { it.ruleId } } + out.componentNotes.map { it.hit.ruleId }),
            unknownSigningBlocks = out.unknownSigningBlocks,
            durationsMs = input.timings?.takeUnless { reproducible }?.let { t -> { durations(t, writersStart) } },
        )
        Files.createDirectories(outDir)
        writers.write(inv, request) { path, content -> files.write(outDir, path, content) }
        // A library's default folder and bundle are named by its own name and version.
        return TailResult(
            decision.code, decision.reasons, writers.resultLine(inv), warnings, library?.name ?: product?.appId,
            if (library != null) library.version else product?.versionName, product?.versionCode, scanComplete,
            library = kind.isLibrary,
        )
    }

    /** An inventory cap of A.5 that dropped [dropped] objects. */
    private class Cap(val code: String, val noun: String, val dropped: Int)

    /**
     * Assets or components were dropped above their A.5 cap: per cap a diagnostic and a `LIMIT-HIT` signal that says how
     * many, and the coverage computed again with them. The inventory is not complete, so the scan is partial (A.6).
     */
    private fun capCoverage(input: TailInput, caps: List<Cap>): Coverage {
        val results = input.results
        results.addDiagnostics(caps.map { AnalyzerDiagnostic("merger", it.code, DiagnosticStatus.BUDGET_EXCEEDED, emptyList()) })
        results.addSignals(
            caps.map {
                CoverageSignal(IngestCodes.LIMIT_HIT, "${it.code}: ${it.dropped} ${it.noun}s dropped above the ${it.noun} cap", CoverageLevel.REDUCED, emptyList())
            },
        )
        return ExitPolicy.coverage(results, input.thresholds.coverage, scanAborted = false, anomalousInput = input.anomalousInput)
    }

    /** A library's own cryptography code drops run-time calls (§5.1.3); the report says how many. No level change. */
    private fun withSuppressed(coverage: Coverage, count: Int): Coverage {
        if (count == 0) return coverage
        val note = CoverageSignal(
            CoverageNotes.RUNTIME_CALLS_NOT_LISTED,
            "$count crypto call(s) inside cryptography code choose the algorithm at run time and are not listed",
            null, emptyList(),
        )
        return coverage.copy(signals = (coverage.signals + note).sortedWith(ModelOrder.signal))
    }

    /** Says which known library the whole file is, so that its findings being the file's own can be checked. */
    private fun ownLibraryNotes(owners: LibraryOwners?, found: List<LibraryFound>): List<CoverageSignal> = owners?.own.orEmpty().map { name ->
        val display = KnowledgeLoader.bundled().enabledLibraries.firstOrNull { it.name == name }?.display ?: name
        val version = versionOf(name, found)
        val named = if (version == null) display else "$display $version"
        CoverageSignal(
            "LIB-OWN-LIBRARY", "All classes of this file belong to the known library $named; its findings are listed as this library's own.",
            null, emptyList(),
        )
    }

    /** The version text found in the code of [name] when it is the scanned file itself (not in `libs/`). */
    private fun versionOf(name: String, found: List<LibraryFound>): String? =
        found.filter { it.name == name && !it.loc.file.startsWith("libs/") }.mapNotNull { it.version }.minOrNull()

    /** [versionOf] the one known library this file is; null when it is none or several. */
    private fun ownVersion(owners: LibraryOwners?, found: List<LibraryFound>): String? =
        owners?.own?.singleOrNull()?.let { versionOf(it, found) }

    private fun withNotes(coverage: Coverage, notes: List<CoverageSignal>): Coverage =
        if (notes.isEmpty()) coverage else coverage.copy(signals = (coverage.signals + notes).sortedWith(ModelOrder.signal))

    private fun capWarning(dropped: Long, noun: String): String = ExitPolicy.partial("$dropped ${noun}s above the $noun cap are not listed")

    private fun durations(t: RunTimings, writersStart: Long): SortedMap<String, Long> {
        val now = clock.nanos()
        return sortedMapOf(
            "total" to ms(now - t.startNanos),
            "ingest" to ms(t.ingestDoneNanos - t.startNanos),
            "analyzers" to ms(t.analyzersDoneNanos - t.ingestDoneNanos),
            "writers" to ms(now - writersStart),
        )
    }

    private fun ms(nanos: Long): Long = maxOf(nanos, 0L) / NANOS_PER_MS

    private fun loadPack(option: String?): LoadedPack = if (option == null) RuleYamlLoader.bundled() else RuleYamlLoader.select(option)

    private fun deadlines(pack: LoadedPack, hitIds: List<String>): List<RuleDeadline> {
        val ids = hitIds.toSet()
        return pack.enabledRules.filter { it.id in ids && it.deadline != null }.map { r ->
            val d = requireNotNull(r.deadline)
            RuleDeadline(r.id, d.deprecatedAfter, d.disallowedAfter, d.jurisdiction)
        }.sortedBy { it.ruleId }
    }

    private fun signerCerts(assets: List<Asset>): List<SignerCertRef> = assets.flatMap { a ->
        val p = a.props as? CertificateProps ?: return@flatMap emptyList()
        p.roles.filter { it == CertRole.APK_SIGNER || it == CertRole.UPLOAD_KEY }.map { SignerCertRef(p.sha256, it) }
    }.sortedDistinct(ModelOrder.signerCert)

    private fun sdkSubject(opts: Map<String, String>, options: AnalysisOptions): SdkSubject? {
        if (options.subjectPackages.isEmpty()) return null
        return SdkSubject(options.subjectPackages, options.subjectOnly, opts[OptionKeys.SUBJECT_NAME], opts[OptionKeys.SUBJECT_VERSION])
    }

    public companion object {
        /** Ignored with `CBM-W012` for an AAR or JAR. */
        private val APP_ONLY_OPTIONS = listOf(OptionKeys.SUBJECT_PACKAGES, OptionKeys.SUBJECT_ONLY, OptionKeys.APP_SIGNING_CERT, OptionKeys.FORCE_ANOMALOUS)

        /** Diagnostic of the `assets-per-inventory` cap (A.5). */
        public const val ASSET_CAP: String = "ASSET-CAP"

        /** Diagnostic of the `components-per-inventory` cap (A.5). */
        public const val COMPONENT_CAP: String = "COMPONENT-CAP"
        private const val NANOS_PER_MS = 1_000_000L
    }
}
