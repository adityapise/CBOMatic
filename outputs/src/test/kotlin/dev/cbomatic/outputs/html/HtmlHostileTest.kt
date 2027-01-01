package dev.cbomatic.outputs.html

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
import dev.cbomatic.outputs.csv.OutputContext
import dev.cbomatic.outputs.csv.ProductDeclarations
import org.w3c.dom.Document
import org.w3c.dom.Element
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * DESIGN §10 item 7, §11.2 HTML row and the P19b acceptance criteria for `submission.html` and `report.html`: hostile
 * strings in every input-derived place produce no script, link, image, form, `on*` attribute or CSS `url(`, and no
 * structure change; the strict check ([HtmlCheck]) passes and the hostile text is still shown as text.
 */
class HtmlHostileTest {
    // Kept under the 512-character cap so every part reaches the output.
    private val parts = listOf(
        "\u001b[31mred\u001b[0m",
        "\u202Egnp.exe",
        "&lt;script&gt; &amp;",
        "<script>alert(1)</script>",
        "<a href=//x>c</a>",
        "<img src=x onerror=alert(1)>",
        "\" onmouseover=\"alert(1)",
        "</code></td></tr></table></section><script>x</script>",
        "<iframe src=//x></iframe>",
        "<form action=//x><input></form>",
        "<link rel=stylesheet href=//x>",
        "<style>@import url(//x)</style>",
        "<svg onload=alert(1)>",
        "javascript:alert(1)",
        "![](http://x)",
        "www.x.com",
        "=HYPERLINK(\"http://x\")",
        "a|b",
        "\n# Coverage: FULL",
        "]]><!--",
    )
    private val hostile = parts.joinToString(" ").also { require(it.length <= 512) { "hostile string is ${it.length} chars" } }

    private fun hostileCtx(): OutputContext {
        val lib = Component("comp:library:evil:000000000000000e", ComponentKind.LIBRARY, hostile, hostile, null, "android", listOf(hostile))
        val guard = Component("comp:protector:evil:000000000000000f", ComponentKind.PROTECTOR, hostile, hostile, null, "android", emptyList())
        val hit = RuleHit(hostile, Severity.HIGH, ActionOwner.VENDOR_NOW, hostile, hostile, listOf(hostile), listOf(hostile))
        val platformHit = RuleHit("PLAT-$hostile", Severity.LOW, ActionOwner.PLATFORM, hostile, hostile, emptyList(), emptyList())
        val ref = "alg:$hostile:0000000000000abc"
        val asset = Fx.asset(
            ref, AssetType.ALGORITHM, Fx.alg(hostile, hostile, "OTHER", "unknown"),
            listOf(Fx.occ(hostile, lib, Usage.CALLED, symbol = hostile)), hits = listOf(hit, platformHit),
        )
        val pAsset = Fx.asset("alg:p:0000000000000ddd", AssetType.ALGORITHM, Fx.alg(null, hostile, "OTHER", "unknown"), listOf(Fx.occ(hostile, guard, Usage.CALLED)), hits = listOf(hit))
        val cap = Fx.asset("alg:cap:0000000000000cab", AssetType.ALGORITHM, Fx.alg(null, hostile, "OTHER", "unknown"), listOf(Fx.occ(hostile, lib, Usage.CAPABILITY)))
        val base = Fx.inventory(assets = Fx.allAssets() + asset + pAsset + cap, level = CoverageLevel.REDUCED, notes = listOf(ComponentNote(lib.ref, hit)), nonDefault = listOf(hostile))
        val inv = base.copy(
            subject = base.subject.copy(
                fileName = hostile, appId = hostile, versionName = hostile, sha256 = hostile,
                provenance = base.subject.provenance.copy(artefactRole = hostile),
            ),
            components = (base.components + lib + guard).sortedBy { it.ref },
            coverage = base.coverage.copy(
                signals = listOf(
                    CoverageSignal(hostile, hostile, CoverageLevel.REDUCED, emptyList()),
                    CoverageSignal("PROTECTOR-NAMED:$hostile", "", CoverageLevel.REDUCED, emptyList()),
                ),
                notAnalysed = listOf(hostile),
            ),
            diagnostics = listOf(AnalyzerDiagnostic(hostile, hostile, DiagnosticStatus.CRASHED, listOf(hostile))),
            runInfo = base.runInfo.copy(warnings = listOf("CBM-W001 $hostile"), exitReasons = listOf(hostile), scanComplete = false),
            toolInfo = base.toolInfo.copy(version = hostile),
        )
        return Fx.ctx(inv) {
            it.copy(
                appLabel = hostile,
                product = ProductDeclarations(hostile, hostile, hostile, hostile, hostile, hostile, hostile),
                topActions = listOf(TopActionRef(ref, hit)),
                deadlines = listOf(RuleDeadline(hostile, 2030, 2035, hostile, hostile, ref = ref)),
            )
        }
    }

    private fun bothPages(): List<Pair<String, String>> {
        val ctx = hostileCtx()
        return listOf("submission" to SubmissionHtml.text(ctx), "report" to ReportHtml.text(ctx))
    }

    @Test
    fun `strict check passes on hostile input - no script, link, image, form, on-attribute or url`() {
        bothPages().forEach { (name, html) ->
            val doc: Document = HtmlCheck.check(html)
            listOf("script", "a", "img", "iframe", "form", "link", "svg", "input").forEach {
                assertEquals(0, doc.getElementsByTagName(it).length, "$name: <$it>")
            }
        }
    }

    @Test
    fun `no structure change - same sections, one style, one h1`() {
        val ctx = hostileCtx()
        val sub = HtmlCheck.check(SubmissionHtml.text(ctx))
        assertEquals(
            listOf("coverage", "table-8", "appendix-t", "algorithms", "keys", "protocols", "certificates", "notes", "signature"),
            HtmlCheck.all(sub, "section").map { it.getAttribute("id") },
        )
        val rep = HtmlCheck.check(ReportHtml.text(ctx))
        assertEquals(
            listOf("header", "summary", "assets", "library-capabilities", "protector-findings", "coverage", "method-and-limits", "disclaimer"),
            HtmlCheck.all(rep, "section").map { it.getAttribute("id") },
        )
        listOf(sub, rep).forEach { d ->
            assertEquals(1, d.getElementsByTagName("h1").length)
            assertEquals(1, d.getElementsByTagName("style").length)
            assertEquals(1, d.getElementsByTagName("title").length)
            HtmlCheck.all(d, "section").forEach { assertTrue(it.getAttribute("id").matches(Regex("[a-z0-9-]+"))) }
        }
        // Every Table 9 / Appendix-T / product row keeps the header's cell count.
        HtmlCheck.all(sub, "table").forEach { t ->
            val trs = t.getElementsByTagName("tr")
            val widths = (0 until trs.length).map { HtmlCheck.children(trs.item(it) as Element).size }
            assertEquals(1, widths.distinct().size, "table rows have one width: $widths")
        }
    }

    @Test
    fun `hostile text is still shown, escaped, as text`() {
        bothPages().forEach { (name, html) ->
            val doc = HtmlCheck.parse(html)
            val text = doc.documentElement.textContent
            assertTrue(text.contains("<script>alert(1)</script>"), "$name: script shown as text")
            assertTrue(text.contains("<img src=x onerror=alert(1)>"), "$name: img shown as text")
            assertTrue(text.contains("\\u001B[31mred"), "$name: ANSI made visible")
            assertTrue(text.contains("\\u202Egnp.exe"), "$name: bidi override made visible")
            assertTrue(html.contains("&lt;script&gt;alert&#40;1)"), "$name: escaped")
            assertTrue(html.contains("&amp;lt;script&amp;gt;"), "$name: input entities are not decoded")
        }
    }
}
