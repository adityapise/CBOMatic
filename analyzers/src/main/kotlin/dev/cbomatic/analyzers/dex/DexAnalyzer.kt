package dev.cbomatic.analyzers.dex

import dev.cbomatic.analyzers.coverage.Obfuscation
import dev.cbomatic.analyzers.dex.sinks.Attribution
import dev.cbomatic.analyzers.dex.sinks.SinkRules
import dev.cbomatic.analyzers.library.LibraryCode
import dev.cbomatic.analyzers.library.LibraryFacts
import dev.cbomatic.analyzers.library.LibraryPass
import dev.cbomatic.analyzers.material.DexMaterial
import dev.cbomatic.analyzers.material.MaterialScanner
import dev.cbomatic.analyzers.pin.OkHttpPins
import dev.cbomatic.analyzers.pin.PinLookup
import dev.cbomatic.api.AnalysisContext
import dev.cbomatic.api.Analyzer
import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.BudgetKind
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageNotes
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.FactKey
import dev.cbomatic.api.LibraryFound
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.Platform
import dev.cbomatic.api.ProtocolConfigFound
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.Usage
import dev.cbomatic.api.WorkUnit

/**
 * The DEX pass (§4.2, §5.1.2): one work unit per DEX file, chain and off-chain; each unit builds a [DexIndex] and
 * publishes one [DexFacts]. Facts are published only after the index is complete, so a failed unit publishes
 * nothing. Sinks (P06b), constants (P07) and library detection (P08) build on the index in the same unit.
 */
public class DexAnalyzer : Analyzer {
    override val id: String = "dex"
    override val version: Int = 1
    override val platforms: Set<Platform> = setOf(Platform.ANDROID)
    override val requires: Set<FactKey<*>> = emptySet()
    override val produces: Set<FactKey<*>> = setOf(DEX_FACTS, LibraryFacts.KEY)

    override fun accepts(a: ArtifactView): Boolean = a.kind.isAndroidApp || a.kind.isLibrary

    override fun units(a: ArtifactView, ctx: AnalysisContext): List<WorkUnit> {
        // A library's class files are converted and read as one unit that runs alone: D8 needs most of the heap.
        val classFiles = if (a.kind.isLibrary) a.entries().filter(LibraryCode::isClass) else emptyList()
        val classUnit = if (classFiles.isEmpty()) emptyList() else listOf(WorkUnit(id, CLASS_UNIT, classFiles, Long.MAX_VALUE))
        val plan = if (a.kind.isLibrary) DexSet.Plan(emptyList(), emptyList()) else DexSet.plan(a.entries())
        val meta = LibraryVersions.entries(a.entries())
        val metaUnit = if (meta.isEmpty()) emptyList() else listOf(WorkUnit(id, META_UNIT, meta, meta.sumOf { it.size }))
        return ((plan.chain + plan.offChain).map { WorkUnit(id, it.display, listOf(it), it.size) } + classUnit + metaUnit).sortedBy { it.key }
    }

    override fun analyze(unit: WorkUnit, a: ArtifactView, ctx: AnalysisContext): AnalyzerResult {
        if (unit.key == META_UNIT) {
            val found = LibraryVersions.findings(unit.entries, ctx.knowledge) { e -> a.bytes(e, minOf(e.size, ctx.limits.maxEntryBytes)) }
            return AnalyzerResult(found, emptyList(), emptyList())
        }
        if (unit.key == CLASS_UNIT) return LibraryPass(this, ctx).run(unit, a)
        val e = unit.entries.single()
        val plan = DexSet.plan(a.entries())
        val offChain = plan.chain.none { it.container == e.container && it.path == e.path }
        val shown = e.display
        if (e.size > ctx.limits.maxDexBytes) {
            return AnalyzerResult(
                emptyList(),
                listOf(CoverageSignal(LIMIT_HIT, LIMIT_DEX, CoverageLevel.REDUCED, listOf(shown))),
                listOf(AnalyzerDiagnostic(id, LIMIT_DEX, DiagnosticStatus.BUDGET_EXCEEDED, listOf(shown))),
            )
        }
        val signals = mutableListOf<CoverageSignal>()
        // A.15 DYNAMIC-LOAD (REDUCED): DEX outside the ART chain.
        if (offChain) signals += CoverageSignal(OFF_CHAIN, OFF_CHAIN_DETAIL, CoverageLevel.REDUCED, listOf(shown))
        // C08: a library's statics can be written by the app that uses it.
        val soleDex = a.kind.isAndroidApp && plan.chain.size + plan.offChain.size == 1
        val pass = dex(a.bytes(e, ctx.limits.maxDexBytes), shown, offChain, ctx, soleDex)
        pass.facts?.let { ctx.publish(DEX_FACTS, it) }
        return pass.result.copy(coverageSignals = (signals + pass.result.coverageSignals).sortedBy { it.code })
    }

    /** What one DEX file gave; [facts] is null when it could not be read. */
    internal class DexPass(val result: AnalyzerResult, val facts: DexFacts?)

    /** The pass over one DEX file, from an app or made in memory from a library's classes; [shown] names it in outputs. */
    internal fun dex(bytes: ByteArray, shown: String, offChain: Boolean, ctx: AnalysisContext, soleDex: Boolean): DexPass {
        val signals = mutableListOf<CoverageSignal>()
        val libraries = LibraryDetector(ctx.knowledge)
        var trackerFailures = false
        var damagedCallSites = false
        val index = try {
            if (bytes.isEmpty()) throw DexMalformedException(DexIndexer.MALFORMED)
            DexIndexer.build(
                bytes, shown, ctx.budgets.constStepsPerMethod, { ctx.log.record(CONST_BUDGET_METHODS, shown) }, libraries.markers,
                { trackerFailures = true }, onDamagedCallSite = { damagedCallSites = true }, soleDex = soleDex,
            ) { n -> ctx.checkpoint(BudgetKind.DEX_INSTRUCTIONS, n) }
        } catch (ex: DexMalformedException) {
            // A broken chain member makes ART refuse the app's code (§5.1.2).
            val code = if (!offChain && ex.code == DexIndexer.MALFORMED) CHAIN_BROKEN else ex.code
            if (!offChain) signals += CoverageSignal(ANOMALOUS, CHAIN_BROKEN, CoverageLevel.REDUCED, listOf(shown))
            return DexPass(AnalyzerResult(emptyList(), signals.sortedBy { it.code }, listOf(AnalyzerDiagnostic(id, code, DiagnosticStatus.FAILED, listOf(shown)))), null)
        }
        if (!DexIndexer.isKnownVersion(index.version)) signals += CoverageSignal(VERSION_UNKNOWN, "DEX ${index.version}", CoverageLevel.REDUCED, listOf(shown))
        val built = DexFactsBuilder.build(
            index, offChain, ctx.thresholds.stringHighEntropyBits, ctx.thresholds.stringStatsMinLength,
            libraryPrefixes = ctx.knowledge.enabledLibraries.flatMap { it.packagePrefixes }, soleDex = soleDex,
            damagedCallSites = damagedCallSites,
        )
        if (built.debuggableHints) signals += CoverageSignal(UNSHRUNK, UNSHRUNK_NOTE, null, listOf(shown))
        val usage = if (offChain) Usage.CAPABILITY else Usage.CALLED
        val uncertain = mutableSetOf<SinkRules.Uncertain>()
        var overLimit = false
        val reading = SinkRules.KeyReading(ctx.limits, ctx.budgets.asn1NodesPerObject)
        val calls = SinkRules(ctx.thresholds.android, Attribution.of(index), usage, reading, { overLimit = true },
            superclassChain = index::superclassChain) { uncertain += it }.findings(index.callSites)
        signals += uncertainNotes(uncertain, shown)
        val libs = libraries.findings(index)
        val (tls, other) = calls.partition { it is ProtocolConfigFound }
        val subtrees = librarySubtrees(libs, ctx)
        val isLibrary = { cls: String -> subtrees.any { cls.startsWith(it) } }
        val cov = ctx.thresholds.coverage
        val protectorMarkers = ctx.knowledge.protectors.flatMap { it.strings }.toSortedSet()
        val facts = built.copy(calledOccurrencesNonLibrary = nonLibraryCalls(calls, subtrees), tlsConfigs = tls.filterIsInstance<ProtocolConfigFound>(),
            tlsCode = TlsCodeDetector(index, usage).candidates(),
            supertypes = TlsCodeDetector.localSupertypes(index),
            obfuscation = Obfuscation.of(index, isLibrary, cov.obfStringMinLength, cov.obfStringEntropyBits),
            protectorStrings = protectorMarkers.filter { m -> index.strings.any { m in it } },
        )
        val material = DexMaterial(ctx, index, if (offChain) Usage.CAPABILITY else Usage.CONFIG).scan()
        val pins = OkHttpPins.scan(index, if (offChain) Usage.CAPABILITY else Usage.CONFIG, id)
        val findings = other + libs + material.findings + PinLookup.resolveAll(pins, ctx.asOf)
        val problems = material.problems + listOfNotNull(TRACKER_FAILED.takeIf { trackerFailures }, MaterialScanner.KEY_UNSUPPORTED.takeIf { overLimit })
        val diagnostics = problems.distinct().sorted().map { AnalyzerDiagnostic(id, it, DiagnosticStatus.SKIPPED, listOf(shown)) }.toMutableList()
        // The file is partial: what a damaged call site did (a lambda, a joined name) is not known.
        if (damagedCallSites) {
            signals += CoverageSignal(ANOMALOUS, CALL_SITE_DAMAGED, CoverageLevel.REDUCED, listOf(shown))
            diagnostics += AnalyzerDiagnostic(id, CALL_SITE_DAMAGED, DiagnosticStatus.FAILED, listOf(shown))
        }
        return DexPass(AnalyzerResult(findings, signals.sortedBy { it.code }, diagnostics), facts)
    }

    /**
     * C17: notes, not a level change. One per value list, the values first and a few places (a detail is cut at 512
     * characters). Lists with a possibly weak RSA size come first, then other RSA lists, so the cap drops them last.
     */
    private fun uncertainNotes(uncertain: Set<SinkRules.Uncertain>, shown: String): List<CoverageSignal> {
        val lists = uncertain.groupBy { it.mayBeWeak to it.what }.entries
            .sortedWith(compareBy({ !it.key.first }, { " RSA " !in it.key.second }, { it.key.second }))
        val dropped = lists.size - UNCERTAIN_SHOWN
        return lists.take(UNCERTAIN_SHOWN).mapIndexed { i, (key, same) ->
            val places = same.map { it.place }.distinct().sorted()
            val label = if (places.size == 1) "Check this place" else "Check these places"
            val morePlaces = if (places.size > PLACES_SHOWN) " (+${places.size - PLACES_SHOWN} more)" else ""
            val rest = if (dropped > 0 && i == UNCERTAIN_SHOWN - 1) " (+$dropped more notes in this file)" else ""
            val detail = "${key.second}. $label: ${places.take(PLACES_SHOWN).joinToString(", ")}$morePlaces$rest"
            val code = if (key.first) CoverageNotes.RSA_SIZE_MAY_BE_WEAK else CoverageNotes.KEY_SIZE_NOT_CERTAIN
            CoverageSignal(code, detail, null, listOf(shown))
        }
    }

    /**
     * CALLED findings outside every library subtree this file shows (known prefixes and structural matches). Libraries
     * found in other DEX files are not seen here (P08 owner decision 7).
     */
    private fun nonLibraryCalls(calls: List<RawFinding>, subtrees: List<String>): Int =
        calls.count { f -> f.usage == Usage.CALLED && subtrees.none { ((f.componentHint as? OwnerHint.CodePackage)?.name ?: "").startsWith(it) } }

    /** Library subtrees this file shows (structural and marker matches) plus the known prefixes, dotted with a trailing dot. */
    private fun librarySubtrees(libs: List<LibraryFound>, ctx: AnalysisContext): List<String> =
        libs.mapNotNull { it.componentHint as? OwnerHint.CodePackage }.map { "${it.name}." } + ctx.knowledge.enabledLibraries.flatMap { it.packagePrefixes }

    public companion object {
        /** The unit that reads Maven version metadata (P08 owner decision 4); never a DEX path. */
        public const val META_UNIT: String = "META-INF"
        /** The one unit that converts and reads the class files of a library. */
        public const val CLASS_UNIT: String = "classes"
        public val DEX_FACTS: FactKey<DexFacts> = FactKey("dexFacts", DexFacts::class)
        public const val LIMIT_HIT: String = "LIMIT-HIT"
        public const val LIMIT_DEX: String = "LIMIT-DEX"
        /** A.15 `DYNAMIC-LOAD`; the engine's attributor finds off-chain DEX by this code and [OFF_CHAIN_DETAIL]. */
        public const val OFF_CHAIN: String = "DYNAMIC-LOAD"
        public const val OFF_CHAIN_DETAIL: String = "DEX outside the ART chain"
        public const val CHAIN_BROKEN: String = "DEX-CHAIN-BROKEN"
        public const val ANOMALOUS: String = "ANOMALOUS-INPUT"
        public const val VERSION_UNKNOWN: String = "DEX-VERSION-UNKNOWN"

        /** Diagnostic (FAILED) and `ANOMALOUS-INPUT` detail: an `invoke-custom` call site of this file cannot be read. */
        public const val CALL_SITE_DAMAGED: String = "DEX-CALL-SITE-DAMAGED"

        /**
         * Diagnostic (SKIPPED, no level change): constant tracking failed in at least one method of this file; those
         * methods keep runtime-determined arguments, the rest of the file is analysed (FIX04).
         */
        public const val TRACKER_FAILED: String = "DEX-CONST-TRACKING-FAILED"

        /** Coverage note for debuggable input (§5.1.3); no level change. The manifest analyzer uses the same code. */
        public const val UNSHRUNK: String = "UNSHRUNK-BUILD"

        private const val UNCERTAIN_SHOWN = 20
        private const val PLACES_SHOWN = 3

        /** Counter: one per method whose constant tracking ran out of steps (A.5). */
        public const val CONST_BUDGET_METHODS: String = "CONST_BUDGET_METHODS"
        public const val UNSHRUNK_NOTE: String = "unshrunk build: library code that is never called is included"
    }
}
