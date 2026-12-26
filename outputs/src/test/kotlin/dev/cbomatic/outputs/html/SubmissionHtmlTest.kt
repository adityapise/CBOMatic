package dev.cbomatic.outputs.html

import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.outputs.Fx
import dev.cbomatic.outputs.appendixt.AppendixTCsv
import dev.cbomatic.outputs.csv.AppendixTMode
import dev.cbomatic.outputs.csv.Disclaimer
import dev.cbomatic.outputs.csv.Footnote
import dev.cbomatic.outputs.csv.ProductCsv
import dev.cbomatic.outputs.csv.Table9Csv
import dev.cbomatic.outputs.csv.Table9Group
import dev.cbomatic.outputs.csv.Table9Rows
import org.w3c.dom.Document
import org.w3c.dom.Element
import org.w3c.dom.Node
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class SubmissionHtmlTest {
    private fun page(level: CoverageLevel = CoverageLevel.FULL): Pair<String, Document> {
        val html = SubmissionHtml.text(Fx.ctx(Fx.inventory(level = level)))
        return html to HtmlCheck.check(html)
    }

    private fun section(doc: Document, id: String): Element = HtmlCheck.all(doc, "section").single { it.getAttribute("id") == id }

    private fun tableRows(e: Element): List<List<String>> =
        HtmlCheck.all(e.ownerDocument, "tr").filter { isInside(it, e) }.map { tr -> HtmlCheck.children(tr).map { HtmlCheck.text(it) } }

    private fun isInside(n: Node, root: Element): Boolean {
        var p: Node? = n
        while (p != null) {
            if (p == root) return true
            p = p.parentNode
        }
        return false
    }

    @Test
    fun `passes the strict HTML check with CSP and print rule`() {
        val (html, _) = page()
        assertTrue(html.startsWith("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\"/>\n<meta http-equiv=\"Content-Security-Policy\""), html.take(200))
    }

    @Test
    fun `sections in the order of DESIGN 8_7, one printed page each`() {
        val (_, doc) = page()
        assertEquals(
            listOf("coverage", "table-8", "appendix-t", "algorithms", "keys", "protocols", "certificates", "notes", "signature"),
            HtmlCheck.all(doc, "section").map { it.getAttribute("id") },
        )
        assertEquals("CBOMatic CBOM submission: com.example.bank 4.2.0 (420)", HtmlCheck.text(HtmlCheck.all(doc, "h1").single()))
        assertEquals("CBOMatic CBOM submission: com.example.bank 4.2.0 (420)", HtmlCheck.text(HtmlCheck.all(doc, "title").single()))
    }

    @Test
    fun `coverage box is red-styled when the level is not FULL`() {
        val box = { d: Document -> HtmlCheck.all(d, "div").single { it.getAttribute("class").startsWith("coverage") } }
        val (_, full) = page()
        assertEquals("coverage full", box(full).getAttribute("class"))
        assertFalse(HtmlCheck.text(box(full)).contains("lower bound"))
        listOf(CoverageLevel.REDUCED, CoverageLevel.MINIMAL).forEach { level ->
            val (html, doc) = page(level)
            val b = box(doc)
            assertEquals("coverage not-full", b.getAttribute("class"), level.name)
            val t = HtmlCheck.text(b)
            assertTrue(t.startsWith("Coverage: $level (97.40% of code bytes analysed)"), t)
            assertTrue(t.contains("lower bound"), t)
            assertTrue(t.contains("PROTECTOR-NAMED:DexGuard"), t)
            assertTrue(t.contains("Artefact role: shipped"), t)
            assertTrue(html.contains(".coverage.not-full { border-color: #c62828;"), "the not-full style is red")
        }
        assertTrue(HtmlCheck.text(box(full)).contains("Artefact role: shipped"))
    }

    @Test
    fun `Table 8, Appendix-T summary and the four Table 9 tables are inline with the CSV rows`() {
        val ctx = Fx.ctx()
        val rows = Table9Rows(ctx)
        val doc = HtmlCheck.check(SubmissionHtml.text(ctx))
        fun norm(r: List<String>) = r.map { it.replace(Regex("\\s+"), " ").trim() }
        val (ph, pd) = ProductCsv.table(ctx, rows)
        assertEquals(listOf(norm(ph)) + pd.map { norm(it) }, tableRows(section(doc, "table-8")))
        val t = section(doc, "appendix-t")
        assertEquals(AppendixTCsv.formName(ctx), HtmlCheck.text(HtmlCheck.children(t).first { it.tagName == "h2" }))
        val (ah, ad) = AppendixTCsv.table(ctx, rows)
        assertEquals(listOf(norm(ah)) + ad.map { norm(it) }, tableRows(t))
        Table9Group.entries.forEach { g ->
            val s = section(doc, g.layoutName.lowercase(Locale.ROOT))
            assertEquals(g.layoutName, HtmlCheck.text(HtmlCheck.children(s).first { it.tagName == "h2" }), "Appendix-T points to section \"${g.layoutName}\"")
            val (h, d) = Table9Csv.table(ctx, g, rows)
            assertEquals(listOf(norm(h)) + d.map { norm(it) }, tableRows(s), g.name)
        }
    }

    @Test
    fun `Appendix-T is always in summary mode in the HTML`() {
        val ctx = Fx.ctx { it.copy(appendixT = AppendixTMode.PER_ASSET) }
        val doc = HtmlCheck.check(SubmissionHtml.text(ctx))
        val srs = tableRows(section(doc, "appendix-t")).drop(1).map { it[0] }
        assertTrue("1.1" in srs && srs.none { it.count { c -> c == '.' } >= 2 }, srs.toString())
    }

    @Test
    fun `notes carry footnotes, disclaimer, versions, evaluation date and artefact SHA-256`() {
        val ctx = Fx.ctx()
        val doc = HtmlCheck.check(SubmissionHtml.text(ctx))
        val notes = section(doc, "notes")
        val t = HtmlCheck.text(notes)
        Footnote.entries.forEach { assertTrue(t.contains("${it.tag} ${it.text}"), it.name) }
        assertTrue(t.contains(Disclaimer.text(ctx)), "disclaimer")
        val rows = tableRows(notes).associate { it[0] to it[1] }
        assertEquals("CBOMatic 0.1.0", rows["Tool"])
        assertEquals("cbomatic-default 2026.12.0 (2026-12-20)", rows["Rule pack"])
        assertEquals("2027-04-16", rows["Evaluation date"])
        assertEquals(Fx.SHA, rows["Artefact SHA-256"])
        assertEquals("reproducible build", rows["Generated on"])
        assertEquals("none", rows["Non-default options"])
        listOf("quantum-safe", "compliant", "certified", "approved").forEach { assertFalse(HtmlCheck.text(doc.documentElement).contains(it, ignoreCase = true), it) }
    }

    @Test
    fun `empty signature block is the last section`() {
        val (_, doc) = page()
        val s = section(doc, "signature")
        assertEquals(listOf(listOf("Authorised signatory", ""), listOf("Name", ""), listOf("Date", ""), listOf("Seal", "")), tableRows(s))
        assertEquals("sign", HtmlCheck.all(doc, "table").last().getAttribute("class"))
    }

    /** Writes both pages to `outputs/build/html-samples/` for the owner's print check (Print → Save as PDF). */
    @Test
    fun `write samples for the print check`() {
        val dir = Path.of("build", "html-samples")
        Files.createDirectories(dir)
        val ctx = Fx.ctx(Fx.inventory(level = CoverageLevel.REDUCED))
        Files.write(dir.resolve(SubmissionHtml.FILE_NAME), SubmissionHtml.write(ctx))
        Files.write(dir.resolve("report.html"), ReportHtml.write(ctx))
        assertTrue(Files.size(dir.resolve(SubmissionHtml.FILE_NAME)) > 0)
    }

    @Test
    fun `deterministic bytes, UTF-8 without BOM`() {
        val a = SubmissionHtml.write(Fx.ctx())
        val b = SubmissionHtml.write(Fx.ctx())
        assertContentEquals(a, b)
        assertFalse(a.size >= 3 && a[0] == 0xEF.toByte() && a[1] == 0xBB.toByte())
        assertTrue(String(a, Charsets.UTF_8).endsWith("</body>\n</html>\n"))
    }
}
