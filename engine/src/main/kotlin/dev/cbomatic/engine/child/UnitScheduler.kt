package dev.cbomatic.engine.child

import dev.cbomatic.api.AnalysisContext
import dev.cbomatic.api.AnalysisOptions
import dev.cbomatic.api.Analyzer
import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.BudgetExceeded
import dev.cbomatic.api.BudgetKind
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.engine.ingest.IngestCodes
import dev.cbomatic.engine.ingest.TempFileUnavailableException
import dev.cbomatic.engine.ingest.ZipEntryCorruptException
import dev.cbomatic.engine.ingest.ZipLimitException
import dev.cbomatic.api.Budgets
import dev.cbomatic.api.DiagnosticLog
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.FactKey
import dev.cbomatic.api.Knowledge
import dev.cbomatic.api.Limits
import dev.cbomatic.api.ModelOrder
import dev.cbomatic.api.ObjectLimits
import dev.cbomatic.api.Thresholds
import dev.cbomatic.api.ModelOrder.sortedDistinct
import dev.cbomatic.api.ToolInfo
import dev.cbomatic.api.WorkUnit
import dev.cbomatic.engine.runner.SpoolRecord
import dev.cbomatic.engine.runner.SpoolWriter
import dev.cbomatic.engine.runner.UnitStatus
import dev.cbomatic.engine.runner.internalError
import java.time.LocalDate
import java.util.Locale
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.ThreadFactory
import java.util.concurrent.Semaphore
import java.util.concurrent.atomic.AtomicInteger

/** Settings shared by every unit context. */
public data class RunSettings(
    val toolInfo: ToolInfo,
    val options: AnalysisOptions,
    val limits: Limits,
    val budgets: Budgets,
    val objectLimits: ObjectLimits,
    val thresholds: Thresholds,
    val asOf: LocalDate,
    val jobs: Int,
    /** Heap the memory semaphore shares out (§4.6); the child's `-Xmx` by default. */
    val memoryBytes: Long = Runtime.getRuntime().maxMemory(),
    /** A.16 knowledge data; the engine loads it from `cbomatic/knowledge/`. */
    val knowledge: Knowledge = Knowledge.EMPTY,
)

/** A planned unit with the analyzer that runs it. */
public data class PlannedUnit(val analyzer: Analyzer, val unit: WorkUnit)

/** Result of the whole analyzer stage in the child. */
public data class StageResult(
    val results: List<AnalyzerResult>,
    /** The unit of each entry of [results]. */
    val units: List<WorkUnit>,
    /** Diagnostics for units that never ran (spool cap). */
    val extraDiagnostics: List<AnalyzerDiagnostic>,
    val allUnitsRan: Boolean,
)

/** A fatal VM error from a unit (never caught there); the child ends with [CHILD_FATAL_EXIT]. */
public class FatalUnitError(cause: VirtualMachineError) : RuntimeException(cause)

/** Facts published by units of earlier phases. Read-only for later phases (A.1). */
internal class FactStore {
    private val values = sortedMapOf<String, MutableList<Pair<String, Any>>>()

    @Synchronized
    fun commit(unitOrderKey: String, published: Map<FactKey<*>, List<Any>>) {
        published.forEach { (key, list) -> list.forEach { values.getOrPut(key.name) { mutableListOf() } += unitOrderKey to it } }
    }

    /** The first value in (analyzer, unit) order (owner decision P03a). */
    @Synchronized
    fun <T : Any> get(key: FactKey<T>): T? =
        values[key.name]?.minByOrNull { it.first }?.second?.let { key.type.javaObjectType.cast(it) }

    /** Every value in (analyzer, unit) order (owner decision P06a). */
    @Synchronized
    fun <T : Any> all(key: FactKey<T>): List<T> =
        values[key.name].orEmpty().sortedBy { it.first }.map { key.type.javaObjectType.cast(it.second) }
}

/**
 * Memory semaphore (§4.6): a unit reserves `weightBytes × unitMemoryFactor` of the heap, counted in MiB; a unit
 * larger than the whole heap reserves all of it and so runs alone.
 */
internal class MemorySemaphore(memoryBytes: Long, private val factor: Int) {
    private val total = maxOf(1L, memoryBytes shr MIB_SHIFT).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
    private val semaphore = Semaphore(total, true)

    fun permits(weightBytes: Long): Int {
        val mib = (weightBytes shr MIB_SHIFT) + if (weightBytes and ((1L shl MIB_SHIFT) - 1) != 0L) 1 else 0
        val wanted = if (mib > total.toLong() / maxOf(factor, 1)) total.toLong() else mib * factor
        return wanted.coerceIn(1L, total.toLong()).toInt()
    }

    fun <T> withPermits(weightBytes: Long, block: () -> T): T {
        val n = permits(weightBytes)
        semaphore.acquireUninterruptibly(n)
        try {
            return block()
        } finally {
            semaphore.release(n)
        }
    }

    private companion object {
        const val MIB_SHIFT = 20
    }
}

/**
 * Plans phases by requires/produces (ties by analyzer id), runs every unit of a phase on one pool of `jobs` threads
 * with 16 MiB stacks, spools each finished unit and withdraws the facts of failed units (A.1, A.5, §4.4).
 */
public class UnitScheduler(private val settings: RunSettings, private val spool: SpoolWriter, private val diagnosticSink: (String) -> Unit) {
    private val facts = FactStore()
    private val memory = MemorySemaphore(settings.memoryBytes, settings.budgets.unitMemoryFactor)

    /** Phases in order; each phase lists its analyzers by id. */
    public fun phases(analyzers: List<Analyzer>): List<List<Analyzer>> {
        val remaining = analyzers.sortedBy { it.id }.toMutableList()
        val phases = mutableListOf<List<Analyzer>>()
        val produced = mutableSetOf<String>()
        while (remaining.isNotEmpty()) {
            val pending = remaining.flatMap { a -> a.produces.map { it.name } }.toSet()
            val ready = remaining.filter { a -> a.requires.all { it.name in produced || it.name !in pending } }
            if (ready.isEmpty()) internalError("analyzer dependency cycle: ${remaining.joinToString { it.id }}")
            phases += ready
            remaining -= ready.toSet()
            ready.forEach { a -> produced += a.produces.map { it.name } }
        }
        return phases
    }

    /** Units of every accepted analyzer, in (analyzerId, unit.key) order. */
    public fun plan(analyzers: List<Analyzer>, view: ArtifactView): List<PlannedUnit> =
        analyzers.flatMap { a -> a.units(view, context(a)).map { PlannedUnit(a, it) } }
            .sortedWith(compareBy<PlannedUnit> { it.unit.analyzerId }.thenBy { it.unit.key })

    public fun run(phases: List<List<Analyzer>>, planned: List<PlannedUnit>, view: ArtifactView): StageResult {
        val counter = AtomicInteger()
        val pool = Executors.newFixedThreadPool(settings.jobs, StackThreadFactory())
        val results = mutableListOf<AnalyzerResult>()
        val finished = mutableListOf<WorkUnit>()
        val skipped = mutableListOf<AnalyzerDiagnostic>()
        val work = mutableMapOf<PlannedUnit, String>()
        try {
            for ((index, phase) in phases.withIndex()) {
                val ids = phase.map { it.id }.toSet()
                val units = planned.filter { it.unit.analyzerId in ids }
                val futures: List<Future<UnitOutcome>> = units.map { p -> pool.submit<UnitOutcome> { runUnit(p, view) } }
                for ((i, f) in futures.withIndex()) {
                    val outcome: UnitOutcome = try {
                        checkNotNull(f.get())
                    } catch (e: ExecutionException) {
                        val cause = e.cause
                        if (cause is VirtualMachineError) throw FatalUnitError(cause)
                        throw e
                    }
                    when (outcome) {
                        is UnitOutcome.Done -> {
                            results += outcome.result
                            finished += units[i].unit
                            work[units[i]] = workLine(units[i], outcome.status, outcome.used)
                            if (outcome.status == UnitStatus.OK) facts.commit(outcome.orderKey, outcome.published)
                        }
                        is UnitOutcome.NotRun -> skipped += outcome.diagnostic
                    }
                    ProtocolWriter.progress("analyze", counter.incrementAndGet(), planned.size)
                }
                ProtocolWriter.progress("phase", index + 1, phases.size)
            }
        } finally {
            pool.shutdownNow()
        }
        // NFR-4 / T08: the work counters of every unit, in plan order (not thread order), for bench/run-bench.
        diagnosticSink(budgetLine())
        planned.forEach { p -> work[p]?.let(diagnosticSink) }
        return StageResult(results, finished, skipped.sortedDistinct(ModelOrder.diagnostic), skipped.isEmpty())
    }

    private sealed interface UnitOutcome {
        data class Done(
            val result: AnalyzerResult,
            val status: UnitStatus,
            val orderKey: String,
            val published: Map<FactKey<*>, List<Any>>,
            val used: List<Long>,
        ) : UnitOutcome
        data class NotRun(val diagnostic: AnalyzerDiagnostic) : UnitOutcome
    }

    private fun runUnit(p: PlannedUnit, view: ArtifactView): UnitOutcome {
        val files = p.unit.entries.map { it.display }.sortedDistinct()
        if (spool.capReached) {
            return UnitOutcome.NotRun(AnalyzerDiagnostic(p.analyzer.id, "SPOOL-CAP", DiagnosticStatus.BUDGET_EXCEEDED, files))
        }
        val ctx = context(p.analyzer)
        val (status, result) = try {
            val r = memory.withPermits(p.unit.weightBytes) { p.analyzer.analyze(p.unit, view, ctx) }
            if (r.findings.size > settings.objectLimits.rawFindingsPerUnit) {
                UnitStatus.BUDGET_EXCEEDED to failed(p, "BUDGET-RAW-FINDINGS", DiagnosticStatus.BUDGET_EXCEEDED, files)
            } else {
                UnitStatus.OK to r
            }
        } catch (e: StackOverflowError) {
            UnitStatus.FAILED to failed(p, "UNIT-STACK-OVERFLOW", DiagnosticStatus.FAILED, files)
        } catch (e: VirtualMachineError) {
            throw e
        } catch (e: ZipLimitException) {
            // An inflation limit (§4.7): the unit is discarded and coverage drops to at most REDUCED (owner decision P04a).
            UnitStatus.BUDGET_EXCEEDED to failed(p, e.code, DiagnosticStatus.BUDGET_EXCEEDED, files).let {
                it.copy(coverageSignals = listOf(CoverageSignal(IngestCodes.LIMIT_HIT, e.code, CoverageLevel.REDUCED, listOf(e.entry))))
            }
        } catch (e: TempFileUnavailableException) {
            // A spilled temp file vanished or is locked (§11.3): CBM-W002, not a generic UNIT-FAILED.
            UnitStatus.FAILED to failed(p, TempFileUnavailableException.CODE, DiagnosticStatus.FAILED, files)
        } catch (e: ZipEntryCorruptException) {
            UnitStatus.FAILED to failed(p, e.code, DiagnosticStatus.FAILED, files)
        } catch (e: BudgetExceeded) {
            UnitStatus.BUDGET_EXCEEDED to failed(p, "BUDGET-" + e.budget.replace('_', '-'), DiagnosticStatus.BUDGET_EXCEEDED, files)
        } catch (e: Throwable) {
            UnitStatus.FAILED to failed(p, "UNIT-FAILED", DiagnosticStatus.FAILED, files)
        }
        spool.writeResult(SpoolRecord(analyzerId = p.analyzer.id, analyzerVersion = p.analyzer.version, unitKey = p.unit.key, status = status, result = result))
        return UnitOutcome.Done(result, status, "${p.unit.analyzerId}\u0000${p.unit.key}", ctx.published(), ctx.used())
    }

    /** `budgets <kind>=<limit> …`: the per-unit limits the `work` lines are measured against. */
    private fun budgetLine(): String =
        BudgetKind.entries.joinToString(" ", prefix = "budgets ") { "${counterName(it)}=${limitOf(settings.budgets, it)}" }

    /** `work <analyzer> <status> weight=<bytes> <kind>=<count> … unit=<key>`; the key is last because it may hold spaces. */
    private fun workLine(p: PlannedUnit, status: UnitStatus, used: List<Long>): String = buildString {
        append("work ").append(p.unit.analyzerId).append(' ').append(status.name).append(" weight=").append(p.unit.weightBytes)
        BudgetKind.entries.forEach { append(' ').append(counterName(it)).append('=').append(used[it.ordinal]) }
        append(" unit=").append(p.unit.key)
    }

    private fun failed(p: PlannedUnit, code: String, status: DiagnosticStatus, files: List<String>): AnalyzerResult =
        AnalyzerResult(emptyList(), emptyList(), listOf(AnalyzerDiagnostic(p.analyzer.id, code, status, files)))

    private fun context(analyzer: Analyzer): UnitContext = UnitContext(analyzer, settings, facts, diagnosticSink)

    private class StackThreadFactory : ThreadFactory {
        private val n = AtomicInteger()
        override fun newThread(r: Runnable): Thread = Thread(null, r, "an-${n.incrementAndGet()}", STACK_BYTES).apply { isDaemon = true }
    }

    public companion object {
        /** 16 MiB analyzer thread stacks (A.5). */
        public const val STACK_BYTES: Long = 16L shl 20

        /** Exit code of the child after a non-OOM VirtualMachineError in a unit (the parent reports CRASHED). */
        public const val CHILD_FATAL_EXIT: Int = 70

        /** Name of a work counter in `scan.log`: `DEX_INSTRUCTIONS` → `dex-instructions`. */
        internal fun counterName(kind: BudgetKind): String = kind.name.lowercase(Locale.ROOT).replace('_', '-')

        internal fun limitOf(budgets: Budgets, kind: BudgetKind): Long = when (kind) {
            BudgetKind.DEX_INSTRUCTIONS -> budgets.dexInstructionsPerUnit
            BudgetKind.ASN1_NODES -> budgets.asn1NodesPerUnit
            BudgetKind.PB_MESSAGES -> budgets.pbMessagesPerFile
            BudgetKind.POOL_STRINGS -> budgets.stringsPerPool
        }
    }
}

/** The context one unit sees. Published facts stay local until the unit succeeds. */
internal class UnitContext(
    private val analyzer: Analyzer,
    private val settings: RunSettings,
    private val store: FactStore,
    private val diagnosticSink: (String) -> Unit,
) : AnalysisContext {
    /** One counter per [BudgetKind]; counts are per unit, so the decision is the same on any thread count (NFR-2). */
    private val used = LongArray(BudgetKind.entries.size)
    private val local = mutableMapOf<FactKey<*>, MutableList<Any>>()
    override val toolInfo: ToolInfo get() = settings.toolInfo
    override val options: AnalysisOptions get() = settings.options
    override val limits: Limits get() = settings.limits
    override val budgets: Budgets get() = settings.budgets
    override val objectLimits: ObjectLimits get() = settings.objectLimits
    override val thresholds: Thresholds get() = settings.thresholds
    override val asOf: LocalDate get() = settings.asOf
    override val knowledge: Knowledge get() = settings.knowledge

    override fun checkpoint(kind: BudgetKind, cost: Long) {
        val n = used[kind.ordinal] + cost
        used[kind.ordinal] = n
        if (n > UnitScheduler.limitOf(settings.budgets, kind)) throw BudgetExceeded(kind.name)
    }

    /** The counters so far, by [BudgetKind] ordinal (a unit runs on one thread, so no lock is needed). */
    fun used(): List<Long> = used.toList()

    override fun <T : Any> fact(key: FactKey<T>): T? = store.get(key)

    override fun <T : Any> facts(key: FactKey<T>): List<T> = store.all(key)

    override fun <T : Any> publish(key: FactKey<T>, value: T) {
        check(key in analyzer.produces) { "analyzer ${analyzer.id} does not declare fact ${key.name}" }
        synchronized(local) { local.getOrPut(key) { mutableListOf() } += value }
    }

    override val log: DiagnosticLog = object : DiagnosticLog {
        override fun record(code: String, entry: String?) {
            diagnosticSink("diagnostic ${analyzer.id} $code ${entry ?: "-"}")
        }
    }

    fun published(): Map<FactKey<*>, List<Any>> = synchronized(local) { local.mapValues { it.value.toList() } }
}
