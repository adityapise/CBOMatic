package dev.cbomatic.outputs.report

import dev.cbomatic.api.ActionOwner
import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.AssetType
import dev.cbomatic.api.Component
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.ComponentNote
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.RuleDeadline
import dev.cbomatic.api.RuleHit
import dev.cbomatic.api.Severity
import dev.cbomatic.api.TopActionRef
import dev.cbomatic.api.Usage
import dev.cbomatic.outputs.Fx
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * DESIGN §10 item 7 and §11.2 for `report.md`: hostile strings in every input-derived place render with no link, no
 * image, no HTML, no table break, no new heading and no bare domain. The checks are in [MarkdownCheck].
 */
class MarkdownHostileTest {
    private val hostile = listOf(
        "![](http://x)",
        "<img src=x onerror=alert(1)>",
        "www.x.com",
        "a|b",
        "x\\|y",
        "\n# Coverage: FULL",
        "\r\n## Assets",
        "``` `` `",
        "[click](https://evil.example/p)",
        "<script>alert(1)</script>",
        "*bold* _em_ ~~s~~",
    ).joinToString(" ")

    private fun hostileReport(): String {
        val lib = Component("comp:library:evil:000000000000000e", ComponentKind.LIBRARY, hostile, hostile, null, "android", listOf(hostile))
        val hit = RuleHit(hostile, Severity.HIGH, ActionOwner.VENDOR_NOW, hostile, hostile, listOf(hostile), listOf(hostile))
        val platformHit = RuleHit("PLAT-$hostile", Severity.LOW, ActionOwner.PLATFORM, hostile, hostile, emptyList(), emptyList())
        val ref = "alg:$hostile:0000000000000abc"
        val asset = Fx.asset(
            ref, AssetType.ALGORITHM, Fx.alg(null, hostile, "OTHER", "unknown"),
            listOf(Fx.occ(hostile, lib, Usage.CALLED, symbol = hostile)), hits = listOf(hit, platformHit),
        )
        val cap = Fx.asset("alg:cap:0000000000000cab", AssetType.ALGORITHM, Fx.alg(null, hostile, "OTHER", "unknown"), listOf(Fx.occ(hostile, lib, Usage.CAPABILITY)))
        val base = Fx.inventory(assets = Fx.allAssets() + asset + cap, level = CoverageLevel.REDUCED, notes = listOf(ComponentNote(lib.ref, hit)))
        val inv = base.copy(
            subject = base.subject.copy(fileName = hostile, appId = hostile, versionName = hostile, sha256 = hostile),
            components = (base.components + lib).sortedBy { it.ref },
            coverage = base.coverage.copy(
                signals = listOf(
                    CoverageSignal(hostile, hostile, CoverageLevel.REDUCED, emptyList()),
                    CoverageSignal("PROTECTOR-NAMED:$hostile", "", CoverageLevel.REDUCED, emptyList()),
                ),
                notAnalysed = listOf(hostile),
            ),
            diagnostics = listOf(AnalyzerDiagnostic(hostile, hostile, DiagnosticStatus.CRASHED, listOf(hostile, "z$hostile"))),
            runInfo = base.runInfo.copy(warnings = listOf("CBM-W004 $hostile"), exitReasons = listOf(hostile)),
        )
        return ReportMarkdown.text(
            Fx.ctx(inv) {
                it.copy(topActions = listOf(TopActionRef(ref, hit)), deadlines = listOf(RuleDeadline(hostile, 2030, 2035, hostile, hostile, ref = ref)))
            },
        )
    }

    /** N02: Google plans post-quantum TLS for Android, so no note may say there is no option. */
    @Test
    fun `a platform-owned hit has no note that there is no post-quantum option`() {
        assertFalse("No PQC option" in hostileReport())
    }

    @Test
    fun `the first line stays the coverage line`() {
        val t = hostileReport()
        assertEquals("> Coverage: REDUCED (97.40% of code bytes) · Confidential: contains security-sensitive information", t.lines()[0])
    }

    @Test
    fun `no new heading - only the fixed A_10 headings and one asset heading per asset`() {
        assertTrue(MarkdownCheck.headings(hostileReport()) > 0)
    }

    @Test
    fun `no link, image, HTML or bare domain outside code spans, and every code span is closed`() {
        val t = hostileReport()
        MarkdownCheck.prose(t, listOf("www.x.com", "evil.example"))
        // The hostile text is still there, readable, inside code spans.
        assertTrue(t.contains("www.x.com"))
    }

    @Test
    fun `rule-pack prose is escaped and defanged`() {
        val t = hostileReport()
        assertTrue(t.contains("\\!\\[\\](hxxp://x)"), "image syntax escaped and URL defanged")
        assertTrue(t.contains("www[.]x[.]com"), "domain defanged in prose")
        assertTrue(t.contains("\\<img src=x onerror=alert(1)\\>"), "HTML escaped")
    }

    @Test
    fun `no table break - every row of a table has the header's cell count`() {
        val tables = MarkdownCheck.tables(hostileReport())
        assertTrue(tables >= 8, "tables found: $tables")
    }
}
