package dev.cbomatic.outputs.html

import dev.cbomatic.api.ActionOwner
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.Severity
import dev.cbomatic.api.TopActionRef
import dev.cbomatic.outputs.Fx
import dev.cbomatic.outputs.csv.Disclaimer
import dev.cbomatic.outputs.csv.OutputContext
import dev.cbomatic.outputs.report.ReportMarkdown
import org.w3c.dom.Element
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ReportHtmlTest {
    private fun ctx(level: CoverageLevel = CoverageLevel.FULL): OutputContext = Fx.ctx(Fx.inventory(level = level)) {
        it.copy(topActions = listOf(TopActionRef(Fx.SECRET, Fx.hit("FIND-HARDCODED-KEY", Severity.CRITICAL, ActionOwner.VENDOR_NOW))))
    }

    @Test
    fun `passes the strict HTML check`() {
        HtmlCheck.check(ReportHtml.text(ctx()))
        HtmlCheck.check(ReportHtml.text(ctx(CoverageLevel.MINIMAL)))
    }

    @Test
    fun `first body element is the coverage line with the confidential banner`() {
        val doc = HtmlCheck.check(ReportHtml.text(ctx(CoverageLevel.REDUCED)))
        val body = HtmlCheck.all(doc, "body").single()
        val first = HtmlCheck.children(body).first()
        assertEquals("p", first.tagName)
        assertEquals("banner", first.getAttribute("class"))
        assertEquals("Coverage: REDUCED (97.40% of code bytes) · Confidential: contains security-sensitive information", HtmlCheck.text(first))
        assertEquals("CBOMatic report: com.example.bank 4.2.0 (420)", HtmlCheck.text(HtmlCheck.children(body)[1]))
    }

    @Test
    fun `same headings in the same order as report_md`() {
        val c = ctx()
        val md = ReportMarkdown.text(c).split('\n').filter { it.startsWith("#") }.map { it.trimStart('#').trim().replace("`", "") }
        val doc = HtmlCheck.check(ReportHtml.text(c))
        val html = mutableListOf<String>()
        fun visit(e: Element) {
            if (e.tagName in setOf("h1", "h2", "h3")) html += HtmlCheck.text(e)
            HtmlCheck.children(e).forEach { visit(it) }
        }
        visit(doc.documentElement)
        assertEquals(md, html)
    }

    @Test
    fun `section and sub-section ids are fixed`() {
        val doc = HtmlCheck.check(ReportHtml.text(ctx()))
        assertEquals(
            listOf("header", "summary", "assets", "library-capabilities", "protector-findings", "coverage", "method-and-limits", "disclaimer"),
            HtmlCheck.all(doc, "section").map { it.getAttribute("id") },
        )
        val h3 = HtmlCheck.all(doc, "h3").map { it.getAttribute("id") }
        assertEquals(
            listOf("counts", "fix-before-release", "plan-dated", "depends-on-platform-or-library", "information", "top-5-actions", "dated-deadlines"),
            h3.take(7),
        )
        assertEquals((1..h3.size - 7).map { "asset-$it" }, h3.drop(7))
    }

    @Test
    fun `content matches report_md - tables, top actions, method text and disclaimer`() {
        val c = ctx()
        val doc = HtmlCheck.check(ReportHtml.text(c))
        val all = HtmlCheck.text(doc.documentElement)
        assertTrue(all.contains("Assets counted: "), all)
        val ol = HtmlCheck.all(doc, "ol").single()
        assertTrue(HtmlCheck.text(ol).startsWith("CRITICAL FIND-HARDCODED-KEY on "), HtmlCheck.text(ol))
        val method = HtmlCheck.all(doc, "section").single { it.getAttribute("id") == "method-and-limits" }
        assertEquals(6, HtmlCheck.all(doc, "li").count { var p = it.parentNode; while (p != null && p != method) p = p.parentNode; p == method })
        assertTrue(HtmlCheck.text(method).contains("Method and limits, text version ${ReportMarkdown.METHOD_VERSION}."))
        assertTrue(ReportHtml.text(c).contains("APK, <code>.apks</code> set or AAB)"), "own backticks become <code>")
        val disclaimer = HtmlCheck.all(doc, "section").single { it.getAttribute("id") == "disclaimer" }
        assertTrue(HtmlCheck.text(disclaimer).contains(Disclaimer.text(c).replace(Regex("\\s+"), " ")), HtmlCheck.text(disclaimer))
        assertTrue(all.contains("Debug build").not())
        listOf("quantum-safe", "compliant", "certified", "approved").forEach { assertFalse(all.contains(it, ignoreCase = true), it) }
    }

    @Test
    fun `deterministic bytes`() {
        assertContentEquals(ReportHtml.write(ctx()), ReportHtml.write(ctx()))
    }
}
