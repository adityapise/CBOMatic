package dev.cbomatic.cli

import dev.cbomatic.outputs.csv.StrictCsv
import dev.cbomatic.outputs.html.StrictHtml
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.w3c.dom.Element

/**
 * §5.7 "Where it appears": the coverage level and the code-bytes share in every output of one scan. The expected texts
 * are written out here, not taken from the writers.
 */
class CoveragePlaces(private val out: Path, private val level: String, private val share: String) {
    /** Checks every file and the stdout [line]. */
    fun assertEverywhere(line: String) {
        assertStdout(line)
        written.forEach { (file, check) -> check(file) }
        // No output may also claim another level.
        for (file in written.keys + OutputFolder.SCAN_LOG) {
            val claims = CLAIM.findAll(text(file)).map { it.groupValues[1] }.toSet()
            assertTrue(claims.all { it == level }, "$file claims $claims, the level is $level")
        }
    }

    fun assertStdout(line: String) =
        assertTrue(Regex("; coverage $level( \\(.*\\))?; exit \\d - .+ -> ").containsMatchIn(line), "stdout without coverage $level: $line")

    /** The check of each output file. */
    val checks: Map<String, (String) -> Unit> =
        CSV.associateWith { ::csv } + mapOf(
            "internal/rbi-annex-iii.csv" to ::rbiInventory,
            "internal/rbi-annex-v.csv" to ::rbiQuestions,
            "READ-ME-FIRST.txt" to { f -> assertEquals("COVERAGE: $level ($share% of code bytes analysed)", text(f).lines()[2], f) },
            "internal/report.html" to ::reportHtml,
            "internal/report.md" to { f -> assertEquals("> $reportLine", text(f).lines().first(), f) },
            "internal/summary.json" to ::summary,
            "submission/cbom.cdx.json" to ::cbom,
            "submission/submission.html" to ::submissionHtml,
        )

    /** The checks of a scan's files: an opt-in file only when the scan wrote it. */
    val written: Map<String, (String) -> Unit> get() = checks.filterKeys { it !in OPT_IN || Files.exists(out.resolve(it)) }

    private val reportLine get() = "Coverage: $level ($share% of code bytes) · Confidential: contains security-sensitive information"

    private fun text(file: String): String = Files.readString(out.resolve(file))

    /** The level in every data row; in Appendix-T also the fixed row. */
    private fun csv(file: String) {
        val rows = StrictCsv.parse(Files.readAllBytes(out.resolve(file)))
        val header = rows[HEADER_ROW]
        val column = header.indexOf(if (file == FINDINGS) "Coverage" else "[CBOMatic] Coverage")
        assertTrue(column >= 0, "$file has no coverage column: $header")
        val data = rows.subList(HEADER_ROW + 1, rows.indexOf(emptyList()))
        assertTrue(data.isNotEmpty(), "$file has no data row")
        data.forEach { assertEquals(level, it[column], "$file: $it") }
        data.map { it.first() }.filter { it.startsWith("No ") }.forEach {
            assertTrue(it.endsWith(" in analysed code (coverage: $level, $share% of code bytes)."), "$file: $it")
        }
        if (file != APPENDIX_T) return
        val fixed = data.single { it[header.indexOf("Data Field")] == "Coverage of this inventory" }
        assertEquals("5.1", fixed.first(), file)
        assertTrue(fixed[header.indexOf("Details")].startsWith("$level, $share% of code bytes"), "$file: $fixed")
    }

    /** The level in the scope row and in every asset row. */
    private fun rbiInventory(file: String) {
        val rows = StrictCsv.parse(Files.readAllBytes(out.resolve(file)))
        val scope = rows.single { it.firstOrNull() == "Inventory Scope" }[1]
        assertTrue("Coverage: $level, $share% of code bytes analysed" in scope, "$file: $scope")
        val header = rows.indexOfFirst { "[CBOMatic] Coverage" in it }
        val column = rows[header].indexOf("[CBOMatic] Coverage")
        val data = rows.drop(header + 1).takeWhile { it.isNotEmpty() }
        assertTrue(data.isNotEmpty(), "$file has no data row")
        data.forEach { assertEquals(level, it[column], "$file: $it") }
    }

    /** The questions with evidence from the scan name the level and the share. */
    private fun rbiQuestions(file: String) {
        val rows = StrictCsv.parse(Files.readAllBytes(out.resolve(file))).filter { it.size > 3 }
        val answered = rows.filter { it[0] in setOf("1", "2", "3", "4", "5", "16") }
        assertEquals(6, answered.size, file)
        answered.forEach { assertTrue("$level, $share% of code bytes analysed" in it[3], "$file: $it") }
    }

    private fun summary(file: String) {
        val s = SummaryView.read(out.resolve(file))
        assertEquals(level to share, s.level to s.codeBytesShare, file)
    }

    private fun cbom(file: String) {
        val c = CbomView(out.resolve(file))
        assertEquals(level to share, c.metadataProperty("coverageLevel") to c.metadataProperty("codeBytesShare"), file)
        assertEquals(listOf(if (level == "FULL") "complete" else "incomplete"), c.compositions, "$file: compositions")
    }

    private fun reportHtml(file: String) {
        val body = StrictHtml.all(StrictHtml.check(text(file)), "body").single()
        assertEquals(reportLine, StrictHtml.children(body).first().textContent, file)
    }

    /** The coverage box comes before every table, and is red unless the level is FULL. */
    private fun submissionHtml(file: String) {
        val doc = StrictHtml.check(text(file))
        val first = StrictHtml.children(StrictHtml.all(doc, "body").single()).first()
        assertEquals("coverage", first.getAttribute("id"), "$file: first section")
        val box: Element = StrictHtml.children(first).single { it.tagName == "div" }
        assertEquals(if (level == "FULL") "coverage full" else "coverage not-full", box.getAttribute("class"), file)
        assertEquals("Coverage: $level ($share% of code bytes analysed)", StrictHtml.children(box).first().textContent, file)
        val css = StrictHtml.all(doc, "style").single().textContent
        assertTrue(".coverage.not-full { border-color: #c62828;" in css, "$file: the box is not red")
    }

    companion object {
        /** Written only when `--format` names them. */
        private val OPT_IN = setOf("internal/rbi-annex-iii.csv", "internal/rbi-annex-v.csv")
        private const val HEADER_ROW = 2
        private const val FINDINGS = "internal/findings.csv"
        private const val APPENDIX_T = "submission/sbi-appendix-t.csv"
        private val CSV = listOf("algorithms", "certificates", "keys", "product", "protocols").map { "submission/certin-$it.csv" } + APPENDIX_T + FINDINGS

        /** Every way an output names the level of the scan ("coverage: X" in empty groups, "Coverage: X", "coverage X"). */
        private val CLAIM = Regex("(?i:coverage:?) (FULL|REDUCED|MINIMAL)\\b")
    }
}
