package dev.cbomatic.engine.runner

import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.AnalysisContext
import dev.cbomatic.api.AnalysisOptions
import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.Analyzer
import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.BudgetKind
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.FactKey
import dev.cbomatic.api.Location
import dev.cbomatic.api.Platform
import dev.cbomatic.api.Usage
import dev.cbomatic.api.WorkCounter
import dev.cbomatic.api.WorkUnit
import dev.cbomatic.engine.child.RunSettings
import dev.cbomatic.engine.child.UnitScheduler
import dev.cbomatic.engine.config.EngineSettings
import dev.cbomatic.engine.ingest.ZipEntryCorruptException
import dev.cbomatic.engine.ingest.ZipLimitException
import java.nio.file.Path
import org.junit.jupiter.api.io.TempDir
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Counts [BudgetKind] work: unit `n<k>` checkpoints k times, one by one. */
private class CountingAnalyzer(private val kind: BudgetKind, private val counts: List<Long>, private val findings: Int = 0) : Analyzer {
    override val id = "count"
    override val version = 1
    override val platforms = setOf(Platform.ANDROID)
    override val requires = emptySet<FactKey<*>>()
    override val produces = emptySet<FactKey<*>>()

    override fun accepts(a: ArtifactView) = true

    override fun units(a: ArtifactView, ctx: AnalysisContext) =
        counts.map { WorkUnit(id, "n%012d".format(it), listOf(EntryRef("", "classes$it.dex", 1, 1, 8, 0)), 1) }

    override fun analyze(unit: WorkUnit, a: ArtifactView, ctx: AnalysisContext): AnalyzerResult {
        val n = unit.key.drop(1).toLong()
        for (i in 0 until n) ctx.checkpoint(kind)
        val f = (0 until findings).map {
            AlgorithmUse(Location("classes.dex", "S$it", null), null, Usage.CALLED, Confidence.HIGH, id, "sink", ArgValue.Const("AES"), null,
                sortedMapOf(), emptyList(), null)
        }
        return AnalyzerResult(f, emptyList(), emptyList())
    }
}

class WorkBudgetTest {
    @TempDir
    lateinit var dir: Path

    private fun settings(overrides: Map<String, String>): EngineSettings = TestOptions.defaults.settings(overrides)

    private fun run(analyzer: Analyzer, s: EngineSettings, jobs: Int, run: Int): List<String> {
        val rs = RunSettings(TestOptions.tool, AnalysisOptions(emptyList(), false, false, "unknown", null), s.limits, s.budgets, s.objectLimits, s.thresholds,
            TestOptions.asOf, jobs)
        val scheduler = UnitScheduler(rs, SpoolWriter(dir.resolve("spool-$jobs-$run"), s.budgets.spoolBytesTotal)) { }
        val view = FakeArtifactView("app.apk", "00")
        val planned = scheduler.plan(listOf(analyzer), view)
        val stage = scheduler.run(scheduler.phases(listOf(analyzer)), planned, view)
        return stage.results.flatMap { it.diagnostics }.map { "${it.code} ${it.status} ${it.affectedFiles}" }.sorted()
    }

    @Test
    fun `the same budget gives the same decision on every run and thread count`() {
        val counts = listOf(0L, 1L, 999L, 1_000L, 1_001L, 5_000L, 250L, 1_000L)
        val analyzer = CountingAnalyzer(BudgetKind.DEX_INSTRUCTIONS, counts)
        val s = settings(mapOf("budget.dex-instructions-per-unit" to "1000"))
        val expected = listOf(
            "BUDGET-DEX-INSTRUCTIONS BUDGET_EXCEEDED [classes1001.dex]",
            "BUDGET-DEX-INSTRUCTIONS BUDGET_EXCEEDED [classes5000.dex]",
        )
        for (jobs in listOf(1, 2, 4, 8)) for (r in 1..5) assertEquals(expected, run(analyzer, s, jobs, r), "jobs=$jobs run=$r")
    }

    @Test
    fun `each per-unit kind uses its own budget`() {
        val s = settings(mapOf("budget.asn1-nodes-per-unit" to "10", "max-pb-messages" to "20", "max-pool-strings" to "30"))
        assertEquals(listOf("BUDGET-ASN1-NODES BUDGET_EXCEEDED [classes11.dex]"), run(CountingAnalyzer(BudgetKind.ASN1_NODES, listOf(10, 11)), s, 2, 1))
        assertEquals(listOf("BUDGET-PB-MESSAGES BUDGET_EXCEEDED [classes21.dex]"), run(CountingAnalyzer(BudgetKind.PB_MESSAGES, listOf(20, 21)), s, 2, 2))
        assertEquals(listOf("BUDGET-POOL-STRINGS BUDGET_EXCEEDED [classes31.dex]"), run(CountingAnalyzer(BudgetKind.POOL_STRINGS, listOf(30, 31)), s, 2, 3))
        assertEquals(emptyList(), run(CountingAnalyzer(BudgetKind.DEX_INSTRUCTIONS, listOf(31)), s, 2, 4))
    }

    @Test
    fun `too many raw findings in one unit discards it`() {
        val s = settings(mapOf("object.raw-findings-per-unit" to "3"))
        assertEquals(emptyList(), run(CountingAnalyzer(BudgetKind.DEX_INSTRUCTIONS, listOf(1), findings = 3), s, 1, 1))
        assertEquals(
            listOf("BUDGET-RAW-FINDINGS BUDGET_EXCEEDED [classes1.dex]"),
            run(CountingAnalyzer(BudgetKind.DEX_INSTRUCTIONS, listOf(1), findings = 4), s, 1, 2),
        )
    }

    @Test
    fun `a zip limit inside a unit gives BUDGET_EXCEEDED and a LIMIT-HIT signal, a corrupt entry FAILED`() {
        fun throwing(t: Throwable) = object : Analyzer by CountingAnalyzer(BudgetKind.DEX_INSTRUCTIONS, listOf(1)) {
            override fun analyze(unit: WorkUnit, a: ArtifactView, ctx: AnalysisContext): AnalyzerResult = throw t
        }
        val s = settings(emptyMap())
        val rs = RunSettings(TestOptions.tool, AnalysisOptions(emptyList(), false, false, "unknown", null), s.limits, s.budgets, s.objectLimits, s.thresholds,
            TestOptions.asOf, 1)
        for ((t, expected) in listOf(
            ZipLimitException("LIMIT-RATIO", "assets/bomb.bin") to "LIMIT-RATIO BUDGET_EXCEEDED",
            ZipEntryCorruptException("ZIP-CRC-MISMATCH", "classes.dex") to "ZIP-CRC-MISMATCH FAILED",
        )) {
            val a = throwing(t)
            val scheduler = UnitScheduler(rs, SpoolWriter(dir.resolve("z-${expected.hashCode()}"), s.budgets.spoolBytesTotal)) { }
            val view = FakeArtifactView("app.apk", "00")
            val r = scheduler.run(scheduler.phases(listOf(a)), scheduler.plan(listOf(a), view), view).results.single()
            assertEquals(expected, r.diagnostics.single().let { "${it.code} ${it.status}" })
            if (t is ZipLimitException) {
                assertEquals("LIMIT-HIT LIMIT-RATIO REDUCED [assets/bomb.bin]", r.coverageSignals.single().let { "${it.code} ${it.detail} ${it.affects} ${it.entries}" })
            }
        }
    }

    @Test
    fun `the log gets the budgets and one work line per unit in plan order on any thread count (T08)`() {
        val s = settings(mapOf("budget.dex-instructions-per-unit" to "1000"))
        val analyzer = CountingAnalyzer(BudgetKind.DEX_INSTRUCTIONS, listOf(1_001L, 3L, 5L))
        val expected = listOf(
            "budgets dex-instructions=1000 asn1-nodes=5000000 pb-messages=2000000 pool-strings=1000000",
            "work count OK weight=1 dex-instructions=3 asn1-nodes=0 pb-messages=0 pool-strings=0 unit=n000000000003",
            "work count OK weight=1 dex-instructions=5 asn1-nodes=0 pb-messages=0 pool-strings=0 unit=n000000000005",
            "work count BUDGET_EXCEEDED weight=1 dex-instructions=1001 asn1-nodes=0 pb-messages=0 pool-strings=0 unit=n000000001001",
        )
        for (jobs in listOf(1, 4)) {
            val lines = mutableListOf<String>()
            val rs = RunSettings(TestOptions.tool, AnalysisOptions(emptyList(), false, false, "unknown", null), s.limits, s.budgets, s.objectLimits, s.thresholds,
                TestOptions.asOf, jobs)
            val scheduler = UnitScheduler(rs, SpoolWriter(dir.resolve("log-$jobs"), s.budgets.spoolBytesTotal)) { synchronized(lines) { lines += it } }
            val view = FakeArtifactView("app.apk", "00")
            scheduler.run(scheduler.phases(listOf(analyzer)), scheduler.plan(listOf(analyzer), view), view)
            assertEquals(expected, lines, "jobs=$jobs")
        }
    }

    @Test
    fun `a work counter stops at its limit without failing`() {
        val c = WorkCounter(3)
        assertTrue(c.add())
        assertTrue(c.add(2))
        assertFalse(c.exhausted)
        assertFalse(c.add())
        assertTrue(c.exhausted)
        assertEquals(4, c.used)
    }

    @Test
    fun `diagnostics above the cap are counted, not kept`() {
        val c = ResultCollector(100, 2)
        c.addDiagnostics(listOf("c", "a", "b").map { AnalyzerDiagnostic(it, "X", DiagnosticStatus.FAILED, emptyList()) })
        assertEquals(listOf("a", "b"), c.diagnostics.map { it.analyzer })
        assertEquals(1, c.diagnosticsDropped)
    }
}
