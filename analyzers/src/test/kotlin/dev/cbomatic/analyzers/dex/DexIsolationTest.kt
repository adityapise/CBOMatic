package dev.cbomatic.analyzers.dex

import dev.cbomatic.analyzers.dex.DexTestSupport.apk
import dev.cbomatic.analyzers.dex.DexTestSupport.dex
import dev.cbomatic.analyzers.dex.DexTestSupport.runAll
import dev.cbomatic.api.BudgetExceeded
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.fixtures.android.DexBuilder
import dev.cbomatic.fixtures.android.FakeContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class DexIsolationTest {
    private val good = dex("Lcom/bank/A;")

    /** Valid magic and header, string IDs pointing past the end. */
    private fun truncated(): ByteArray = good.copyOf(0x70 + 8)

    @Test
    fun `one malformed DEX fails its unit only - its facts are withdrawn and the others still index`() {
        val runs = runAll(apk(mapOf("classes.dex" to good, "classes2.dex" to truncated(), "classes3.dex" to dex("Lcom/bank/C;"))))
        val bad = runs.getValue("classes2.dex")
        val d = bad.result.diagnostics.single()
        assertEquals(Triple(DexAnalyzer.CHAIN_BROKEN, DiagnosticStatus.FAILED, listOf("classes2.dex")), Triple(d.code, d.status, d.affectedFiles))
        assertEquals(DexAnalyzer.ANOMALOUS to CoverageLevel.REDUCED, bad.result.coverageSignals.single().let { it.code to it.affects })
        assertEquals(emptyList(), bad.facts)
        assertEquals(setOf("com.bank.A"), runs.getValue("classes.dex").facts.single().definedClasses)
        assertEquals(setOf("com.bank.C"), runs.getValue("classes3.dex").facts.single().definedClasses)
    }

    @Test
    fun `a zero-length chain DEX breaks the chain - a bad off-chain DEX is only DEX-MALFORMED`() {
        val runs = runAll(apk(mapOf("classes.dex" to ByteArray(0), "assets/p.dex" to truncated())))
        assertEquals(DexAnalyzer.CHAIN_BROKEN, runs.getValue("classes.dex").result.diagnostics.single().code)
        val off = runs.getValue("assets/p.dex").result
        assertEquals(DexIndexer.MALFORMED, off.diagnostics.single().code)
        assertEquals(listOf(DexAnalyzer.OFF_CHAIN), off.coverageSignals.map { it.code })
    }

    @Test
    fun `a 041 container whose next section lies past the end is DEX-CONTAINER-BAD-SECTION`() {
        val b = DexBuilder.containerPastEnd(good)
        assertEquals(DexIndexer.BAD_SECTION, assertFailsWith<DexMalformedException> { DexIndexer.sectionOffsets(b) }.code)
        val d = runAll(apk(mapOf("classes.dex" to b))).getValue("classes.dex").result.diagnostics.single()
        assertEquals(DexIndexer.BAD_SECTION, d.code)
        DexBuilder.putU32(b, 0x70, b.size.toLong())
        DexBuilder.putU32(b, 0x20, 0x40) // file_size smaller than the header
        assertEquals(DexIndexer.BAD_SECTION, assertFailsWith<DexMalformedException> { DexIndexer.sectionOffsets(b) }.code)
    }

    @Test
    fun `an unknown DEX version is read best-effort with a signal`() {
        val r = runAll(apk(mapOf("classes.dex" to DexBuilder.withVersion(good, "045")))).getValue("classes.dex")
        assertEquals(listOf(DexAnalyzer.VERSION_UNKNOWN), r.result.coverageSignals.map { it.code })
        assertEquals(setOf("com.bank.A"), r.facts.single().definedClasses)
    }

    @Test
    fun `a DEX over --max-dex gives a limit diagnostic and a lowered-coverage signal`() {
        val limits = FakeContext.DEFAULT_LIMITS.copy(maxDexBytes = 64)
        val r = runAll(apk(mapOf("classes.dex" to good))) { FakeContext(limits) }.getValue("classes.dex")
        val d = r.result.diagnostics.single()
        assertEquals(Triple(DexAnalyzer.LIMIT_DEX, DiagnosticStatus.BUDGET_EXCEEDED, listOf("classes.dex")), Triple(d.code, d.status, d.affectedFiles))
        val s = r.result.coverageSignals.single()
        assertEquals(Triple(DexAnalyzer.LIMIT_HIT, DexAnalyzer.LIMIT_DEX, CoverageLevel.REDUCED), Triple(s.code, s.detail, s.affects))
        assertEquals(emptyList(), r.facts)
    }

    @Test
    fun `the instruction budget stops the unit before it publishes`() {
        val big = DexBuilder.dex(DexBuilder.cls("Lbig;", body = (1..3000).joinToString("\n") { "nop" } + "\nreturn-void"))
        val ctx = FakeContext(budgetPerKind = 2048)
        val a = DexAnalyzer()
        val view = apk(mapOf("classes.dex" to big))
        assertFailsWith<BudgetExceeded> { a.analyze(a.units(view, ctx).single(), view, ctx) }
        assertTrue(ctx.facts(DexAnalyzer.DEX_FACTS).isEmpty())
    }
}
