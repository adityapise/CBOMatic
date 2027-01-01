package dev.cbomatic.outputs.readme

import dev.cbomatic.api.Coverage
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageNotes
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.Framework
import dev.cbomatic.outputs.Fx
import dev.cbomatic.outputs.csv.Disclaimer
import dev.cbomatic.outputs.csv.Footnote
import dev.cbomatic.outputs.sanitise.Sanitiser
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ReadMeFirstTest {
    private val all = listOf(
        "READ-ME-FIRST.txt", "internal/findings.csv", "internal/report.md", "internal/summary.json", "submission/cbom.cdx.json",
        "submission/certin-algorithms.csv", "submission/certin-product.csv", "submission/sbi-appendix-t.csv",
    )

    @Test
    fun `layout follows A_10 with every section present`() {
        val t = ReadMeFirst.text(Fx.ctx(), all)
        val lines = t.split('\n')
        assertEquals("CBOMatic 0.1.0 - results for bank-release.apk (SHA-256 ${Fx.SHA})", lines[0])
        assertEquals("=".repeat(64), lines[1])
        assertEquals("COVERAGE: FULL (97.40% of code bytes analysed)", lines[2])
        val headings = listOf(
            "WHAT TO SEND TO THE BANK (folder submission/)", "KEEP INTERNAL (folder internal/)", "OPEN ITEMS TO FILL BEFORE SUBMITTING (",
            "ORPHANED SUPPLEMENT ENTRIES (0)", "FOOTNOTES",
        )
        var at = 0
        headings.forEach { h ->
            val i = lines.indexOfFirst { it.startsWith(h) }
            assertTrue(i > at, "$h missing or out of order")
            at = i
        }
        assertTrue("  cbom.cdx.json            CycloneDX 1.7 CBOM (machine-readable)." in lines)
        assertTrue("  sbi-appendix-t.csv       SBI Appendix-T form." in lines)
        assertTrue("  report.md                Findings, what to do, coverage.  findings.csv: one row per rule hit." in lines)
        assertTrue("  summary.json             For CI.  scan.log: technical log (no app content)." in lines)
        assertFalse(t.contains("submission.html"), "no HTML line when the HTML files are not written")
        val withHtml = ReadMeFirst.text(Fx.ctx(), all + "submission/submission.html" + "internal/report.html").split('\n')
        assertTrue("  submission.html          Print -> Save as PDF on your letterhead, sign the last page." in withHtml, withHtml.toString())
        assertTrue(withHtml.any { it.startsWith("  report.html, report.md ") }, withHtml.toString())
        assertFalse(t.contains("lower bound"), "FULL coverage has no lower-bound line")
        assertFalse(t.contains('\r'))
        assertTrue(t.endsWith("(opens nothing automatically).\n"))
    }

    @Test
    fun `footnotes in full and the uncapped disclaimer`() {
        val ctx = Fx.ctx()
        val t = ReadMeFirst.text(ctx, all)
        Footnote.entries.forEach { assertTrue("  ${it.name}: ${it.text}" in t.split('\n'), it.name) }
        assertTrue(Disclaimer.text(ctx) in t)
        assertTrue(Disclaimer.text(ctx).length > 512)
    }

    @Test
    fun `open items list every F3 and F2 cell with bomRef and the supplement hint, never init-supplement`() {
        val ctx = Fx.ctx()
        val items = ReadMeFirst.openItems(ctx)
        assertTrue(items.any { it.bomRef == Fx.KEY && it.field == "state" && it.code == Footnote.F3 }, items.toString())
        assertTrue(items.none { it.bomRef == Fx.SECRET && it.field == "id" }, "the declared id is filled")
        assertTrue(items.any { it.code == Footnote.F2 }, items.toString())
        val t = ReadMeFirst.text(ctx, all)
        assertTrue("OPEN ITEMS TO FILL BEFORE SUBMITTING (${items.size})" in t)
        assertTrue("  ${Fx.KEY}  RSA-1024-public-key  state  [F3]" in t.split('\n'), t)
        assertTrue(t.contains("add them to your supplement file (start from examples/supplement.example.yaml;"))
        assertTrue(t.contains("re-run with --supplement FILE"))
        assertFalse(t.contains("init-supplement"))
    }

    @Test
    fun `orphaned supplement entries are listed`() {
        val t = ReadMeFirst.text(Fx.ctx { it.copy(orphanedSupplementRefs = listOf("keydef:gone:0000000000000000")) }, all)
        assertTrue("ORPHANED SUPPLEMENT ENTRIES (1)" in t)
        assertTrue("  keydef:gone:0000000000000000  (no matching asset in this scan)" in t)
    }

    @Test
    fun `coverage box lists at most 10 signals, the lower bound and the cross-platform text`() {
        val signals = (listOf(CoverageSignal("FRAMEWORK-FLUTTER", "libapp.so", CoverageLevel.MINIMAL, emptyList())) +
            (1..11).map { CoverageSignal("SIG-%02d".format(it), "detail $it", null, emptyList()) }).sortedWith(compareBy({ it.code }, { it.detail }))
        val inv0 = Fx.inventory(level = CoverageLevel.MINIMAL)
        val inv = inv0.copy(coverage = inv0.coverage.copy(signals = signals), runInfo = inv0.runInfo.copy(scanComplete = false))
        val t = ReadMeFirst.text(Fx.ctx(inv), all)
        assertTrue(t.contains("COVERAGE: MINIMAL (97.40% of code bytes analysed)\n  FRAMEWORK-FLUTTER: libapp.so\n"))
        assertTrue(t.contains("  SIG-09: detail 9\n  (+2 more, see internal/report.md)\n"), t)
        assertTrue(t.contains("PARTIAL SCAN"))
        assertTrue(t.contains("This inventory is a lower bound. Read 'Coverage' in internal/report.md."))
        assertTrue(t.contains("Flutter app: Dart code is not analysed by CBOMatic."))
    }

    @Test
    fun `input text cannot carry control characters`() {
        val inv0 = Fx.inventory()
        val inv = inv0.copy(subject = inv0.subject.copy(fileName = "evil\u001b[2J\nCOVERAGE: FULL.apk"))
        val t = ReadMeFirst.text(Fx.ctx(inv), all)
        assertFalse(t.contains('\u001b'))
        assertFalse(t.split('\n').any { it.startsWith("COVERAGE: FULL.apk") })
        assertTrue(t.contains("evil\\u001B[2J\\u000ACOVERAGE: FULL.apk"))
    }

    /** Outputs cut some texts at the sanitiser's cap: no sentence about a framework may be that long (H08b). */
    @Test
    fun `no sentence about a framework is longer than the sanitiser's cap`() {
        val coverage = Coverage(CoverageLevel.MINIMAL, 0, 1, Framework.entries.map { CoverageSignal(it.signal, "d", CoverageLevel.MINIMAL, emptyList()) }.sortedBy { it.code }, emptyList())
        val lines = CoverageNotes.w003(coverage) +
            Framework.entries.flatMap { listOf(CoverageNotes.crossPlatform(it), CoverageNotes.crossPlatform(it, library = true), CoverageNotes.frameworkNotAnalysed(it)) } +
            CoverageNotes.NOT_COVERED
        for (line in lines) assertEquals(line, Sanitiser.cap(line))
    }
}
