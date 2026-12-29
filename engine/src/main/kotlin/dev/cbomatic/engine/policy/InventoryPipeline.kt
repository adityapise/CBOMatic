package dev.cbomatic.engine.policy

import dev.cbomatic.api.AnalysisOptions
import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.Asset
import dev.cbomatic.api.Component
import dev.cbomatic.api.ComponentNote
import dev.cbomatic.api.Coverage
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.FrameworkData
import dev.cbomatic.api.Inventory
import dev.cbomatic.api.Knowledge
import dev.cbomatic.api.PackRef
import dev.cbomatic.api.PathGlob
import dev.cbomatic.api.ProductFacts
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.RunInfo
import dev.cbomatic.api.ScanSubject
import dev.cbomatic.api.Severity
import dev.cbomatic.api.ToolInfo
import dev.cbomatic.api.UnknownSigningBlock
import dev.cbomatic.engine.attribute.Attributor
import dev.cbomatic.engine.attribute.LibraryOwners
import dev.cbomatic.engine.merge.MergeOptions
import dev.cbomatic.engine.merge.MergeSubject
import dev.cbomatic.engine.merge.Merger
import dev.cbomatic.engine.normalise.Normaliser
import dev.cbomatic.engine.supplement.DefaultSupplementApplier
import dev.cbomatic.engine.supplement.Supplement
import dev.cbomatic.engine.supplement.SupplementApplier
import java.time.LocalDate

/** What one run feeds the tail of the pipeline. [pinDbDate] is the pin-db snapshot date (`PinDbHeader`), if bundled. */
public data class PipelineInput(
    val findings: List<RawFinding>,
    val signals: List<CoverageSignal>,
    val product: ProductFacts?,
    val options: AnalysisOptions,
    val subject: MergeSubject,
    val asOf: LocalDate,
    val pinDbDate: LocalDate?,
    val supplement: Supplement? = null,
    /** `--include-capabilities` (§5.1.3). */
    val includeCapabilities: Boolean = false,
    /** Called as soon as [findings] are sorted into assets and no longer read, so that the caller can free them. */
    val onCollected: () -> Unit = {},
    /** Set for an AAR or JAR: who owns its code. */
    val library: LibraryOwners? = null,
    /** [MergeOptions.allPlacesSeen]. */
    val allPlacesSeen: Boolean = true,
)

/**
 * The sorted result: components by ref, assets by bomRef, component notes; warnings (`CBM-W005`, `CBM-W006`,
 * `CBM-W009`), orphaned supplement bomRefs, the severities `--fail-on` counts (P03b) and the top actions.
 */
public data class PipelineOutput(
    val components: List<Component>,
    val assets: List<Asset>,
    val componentNotes: List<ComponentNote>,
    val warnings: List<String>,
    val orphanedSupplementRefs: List<String>,
    val hitSeverities: List<Severity>,
    val topActions: List<TopAction>,
    val suppressedRuntimeCalls: Int,
    val rulePack: PackRef,
    /** How many assets above `assets-per-inventory` (A.5) are not in [assets]. */
    val assetsDropped: Int,
    /** Signing block entries with an unknown ID (§5.4), sorted. */
    val unknownSigningBlocks: List<UnknownSigningBlock> = emptyList(),
    /** How many components above `components-per-inventory` (A.5) are not in [components]. */
    val componentsDropped: Int = 0,
) {
    /** The [Inventory] of this run with the parts the runner and CLI own. */
    public fun inventory(subject: ScanSubject, coverage: Coverage, diagnostics: List<AnalyzerDiagnostic>, toolInfo: ToolInfo, runInfo: RunInfo): Inventory =
        Inventory(subject, components, assets, componentNotes, coverage, diagnostics, toolInfo, runInfo)
}

/**
 * Normaliser → Attributor → Merger → (supplement) → Policy engine (DESIGN §4 diagram), for one run's raw findings.
 * Pure and deterministic: no clock (everything dated uses [PipelineInput.asOf]), no file access.
 */
public class InventoryPipeline(
    private val knowledge: Knowledge,
    private val normaliser: Normaliser,
    private val pack: LoadedPack,
    private val defaults: PolicyDefaults,
    private val maxOccurrencesPerAsset: Int,
    private val maxAssets: Int = Int.MAX_VALUE,
    /** Components kept, first by ref. Applied after the policy, so owners and rule hits do not depend on the cap. */
    private val maxComponents: Int = Int.MAX_VALUE,
    private val supplementApplier: SupplementApplier = DefaultSupplementApplier(),
) {
    public fun run(input: PipelineInput): PipelineOutput {
        val (collected, suppressedRuntimeCalls) = collect(input)
        input.onCollected()
        val merged = collected.finish()
        val supplemented = input.supplement?.let { supplementApplier.apply(merged.assets, it) }
        val result = PolicyEngine(pack, input.asOf, maxAssets, knowledge.ruleExceptions).evaluate(supplemented?.assets ?: merged.assets, merged.components, merged.input)
        val warnings = (pack.warnings + supplemented?.warnings.orEmpty() + Freshness.warnings(input.asOf, input.pinDbDate, pack.ref, defaults.pinDbMaxAgeDays))
            .distinct().sorted()
        val allComponents = merged.components.map { it.component }.sortedBy { it.ref }
        val components = allComponents.take(maxComponents)
        val componentNotes = if (components.size == allComponents.size) {
            result.componentNotes
        } else {
            val kept = components.mapTo(HashSet()) { it.ref }
            result.componentNotes.filter { it.componentRef in kept }
        }
        return PipelineOutput(
            components = components,
            assets = result.assets,
            componentNotes = componentNotes,
            warnings = warnings,
            orphanedSupplementRefs = supplemented?.orphaned.orEmpty(),
            hitSeverities = FailOnSeverities.of(result.assets, componentNotes),
            topActions = TopActions.of(result.assets),
            suppressedRuntimeCalls = suppressedRuntimeCalls,
            rulePack = pack.ref,
            assetsDropped = result.assetsDropped,
            unknownSigningBlocks = merged.input.unknownSigningBlocks,
            componentsDropped = allComponents.size - components.size,
        )
    }

    /** The collected findings and the number of suppressed call sites; nothing else of the attribution outlives this call. */
    private fun collect(input: PipelineInput): Pair<Merger.Collected, Int> {
        val attribution = Attributor(knowledge).attribute(input.findings, input.signals, input.product, input.options, input.library)
        val options = MergeOptions(
            maxOccurrencesPerAsset = maxOccurrencesPerAsset,
            cronetPqDefaultFromMajor = defaults.cronetPqDefaultFromChromium,
            includeCapabilities = input.includeCapabilities,
            subjectOnly = input.options.subjectOnly && input.options.subjectPackages.isNotEmpty(),
            compiledAppCode = compiledAppCode(knowledge.frameworks),
            allPlacesSeen = input.allPlacesSeen,
        )
        return Merger(normaliser, options).collect(attribution, input.product, input.subject) to attribution.suppressedRuntimeCalls
    }

    internal companion object {
        /** `codeEntries` of every framework and the .NET assembly stores: where an app's own compiled code sits (C12). */
        fun compiledAppCode(data: FrameworkData): List<PathGlob> =
            (data.frameworks.flatMap { it.codeEntries } + data.dotnetAssemblyStore?.entries.orEmpty().map { it.glob }).map(::PathGlob)
    }
}
