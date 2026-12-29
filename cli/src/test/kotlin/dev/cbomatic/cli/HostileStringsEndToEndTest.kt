package dev.cbomatic.cli

import dev.cbomatic.outputs.DefaultOutputSuite
import dev.cbomatic.outputs.xlsx.StrictXlsx
import dev.cbomatic.outputs.csv.StrictCsv
import dev.cbomatic.outputs.html.StrictHtml
import dev.cbomatic.outputs.report.MarkdownCheck
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.TestInstance
import org.junit.jupiter.api.io.TempDir

/**
 * §10 #7, §11.2: [HostileTexts] go through a real scan into every output. Each test checks one kind of output for two
 * things: the hostile texts arrived, and they are data there, not markup, formulas, terminal codes or new lines. The
 * expected forms are written out here and do not use the Sanitiser. `app` is the hostile APK; `splits` a harmless
 * `.apks` whose missing split names go into a warning, the only input text that reaches the log line by line.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class HostileStringsEndToEndTest {
    private class Scan(work: Path, bytes: ByteArray, vararg options: String) {
        private val input = Files.write(Files.createDirectories(work).resolve(HostileTexts.FILE_NAME), bytes)
        private val run = CliFx.real(work, "scan", input.toString(), "-o", HostileTexts.OUT_NAME, "-v", *options)
        val exit = run.first
        val stdout = run.second.out.toString()
        val stderr = run.second.errText
        private val out: Path = work.resolve(HostileTexts.OUT_NAME)
        val names: List<String> = HostileScan.files(out)

        fun path(file: String): Path = out.resolve(file)

        fun bytes(file: String): ByteArray = Files.readAllBytes(path(file))

        fun text(file: String): String = String(bytes(file), Charsets.UTF_8)
    }

    private lateinit var app: Scan
    private lateinit var splits: Scan

    @BeforeAll
    fun scan(@TempDir dir: Path) {
        app = Scan(dir.resolve("app"), HostileTexts.apk, "--bundle", "--format", "all,rbi,xlsx")
        splits = Scan(dir.resolve("splits"), HostileTexts.apks, "--format", "all,rbi,xlsx")
        assertEquals(5 to 0, app.exit to splits.exit, app.stderr + splits.stderr)
    }

    @Test
    fun `every output of the tool is checked here`() {
        val owned = DefaultOutputSuite().ownedFiles
        val checked = CSV + RBI + HTML + JSON + REPORT_MD + README + XLSX
        assertEquals(owned.sorted(), checked.sorted(), "an output without a hostile-string check")
        val (bundle, other) = app.names.partition { it.endsWith(OutputFolder.BUNDLE_SUFFIX) }
        assertEquals((owned + OutputFolder.SCAN_LOG).sorted(), other)
        // File names made from the package and version name.
        assertTrue(bundle.single().matches(Regex("[A-Za-z0-9._-]+")), bundle.toString())
    }

    // ---- CSV -------------------------------------------------------------------------------------------------------

    @Test
    fun `CSV - no cell starts a formula, and quoting keeps every row whole`() {
        for (scan in listOf(app, splits)) for (file in CSV) {
            val rows = StrictCsv.parse(scan.bytes(file))
            rows.flatten().forEach { c -> assertTrue(c.isEmpty() || c[0] !in FORMULA_START, "$file: formula cell $c") }
            val end = rows.indexOf(emptyList())
            assertTrue(end > 3, "$file: no data rows")
            assertEquals(setOf(rows[2].size), rows.subList(2, end).map { it.size }.toSet(), "$file: cells per row")
            assertEquals(listOf(1, 1), rows.take(2).map { it.size }, "$file: preamble")
            assertEquals((1..7).map { "# F$it" }, rows.drop(end + 1).map { it.single().take(4) }.filter { it.startsWith("# F") }, "$file: footnotes")
        }
    }

    @Test
    fun `CSV - the hostile texts arrive, formulas with a leading apostrophe`() {
        val expected = HostileTexts.all.map { csvCell(it) }.toSet()
        assertEquals(emptySet(), expected - column("submission/certin-algorithms.csv", "Name"), "algorithm names")
        assertEquals(emptySet(), expected - column("internal/findings.csv", "Asset name"), "asset names in the findings")
        val certificates = column("submission/certin-certificates.csv", "Name")
        assertEquals(HostileTexts.subjects.size, StrictCsv.parse(app.bytes("submission/certin-certificates.csv")).indexOf(emptyList()) - 3)
        assertEquals(emptySet(), setOf("'=HYPERLINK(\"http://x.example/f\",\"go\")", "'+cmd", "'-2+3", "'@SUM(1+1)*cmd", "<img src=x>") - certificates)
        // The evidence cell of the RSA key files starts with a file name of the archive root.
        assertTrue(column("internal/findings.csv", "Evidence").any { it.startsWith("'\tTAB first.pem ") })
        // Package name, app label and version name start with =1+2, +1 and -1.
        val product = StrictCsv.parse(app.bytes("submission/certin-product.csv")).flatten()
        listOf("'=1+2 =HYPERLINK", "'+1 =HYPERLINK", "'-1 =HYPERLINK").forEach { p -> assertTrue(product.any { it.startsWith(p) }, "no cell $p…") }
        CSV.forEach { assertTrue(visible(HostileTexts.FILE_NAME) in app.text(it), "$it: file name in the disclaimer") }
    }

    @Test
    fun `CSV - ANSI escapes, control characters and bidi overrides are escaped as for the terminal`() {
        // TAB and line breaks stay: the formula apostrophe and the quoting take care of them.
        for (scan in listOf(app, splits)) for (file in CSV) assertVisible(file, StrictCsv.text(scan.bytes(file)), "\r\n\t")
        val names = column("submission/certin-algorithms.csv", "Name")
        assertTrue(names.containsAll(listOf("ansi\\u001B[31mred", "bidi\\u202Egnp.exe")), names.toString())
        assertTrue(names.any { it.startsWith("'\r\n# Coverage") }, "a leading line feed gets the apostrophe")
    }

    private fun column(file: String, header: String): Set<String> {
        val rows = StrictCsv.parse(app.bytes(file))
        val at = rows[2].indexOf(header).also { assertTrue(it >= 0, "$file has no column $header") }
        return rows.subList(3, rows.indexOf(emptyList())).map { it[at] }.toSet()
    }

    /** The RBI drafts have rows of their own above the header, so they are checked apart from [CSV]. */
    @Test
    fun `CSV - the RBI drafts hold the hostile texts as data`() {
        for (scan in listOf(app, splits)) for (file in RBI) {
            val rows = StrictCsv.parse(scan.bytes(file))
            rows.flatten().forEach { c -> assertTrue(c.isEmpty() || c[0] !in FORMULA_START, "$file: formula cell $c") }
            assertVisible(file, StrictCsv.text(scan.bytes(file)), "\r\n\t")
        }
        val inventory = StrictCsv.parse(app.bytes("internal/rbi-annex-iii.csv"))
        val header = inventory.indexOfFirst { "Algorithm and Variant" in it }
        val data = inventory.drop(header + 1).takeWhile { it.isNotEmpty() }
        assertEquals(setOf(inventory[header].size), data.map { it.size }.toSet(), "cells per row")
        val names = data.map { it[inventory[header].indexOf("Algorithm and Variant")] }.toSet()
        assertEquals(emptySet(), HostileTexts.all.map { csvCell(it) }.toSet() - names, "algorithm names")
        RBI.forEach { assertTrue(visible(HostileTexts.FILE_NAME) in app.text(it), "$it: file name in the disclaimer") }
    }

    // ---- XLSX ------------------------------------------------------------------------------------------------------

    @Test
    fun `XLSX - the hostile texts are plain text cells of a well-formed workbook`() {
        for (scan in listOf(app, splits)) {
            val sheets = StrictXlsx.sheets(scan.bytes(XLSX.single()))
            sheets.values.flatten().flatten().forEach { assertVisible(XLSX.single(), it, "\n\t") }
            sheets.values.forEach { rows -> assertTrue(rows.any { r -> r.any { visible(HostileTexts.FILE_NAME) in it } }, "file name in the disclaimer") }
        }
        val names = StrictXlsx.sheets(app.bytes(XLSX.single())).getValue("Algorithms").mapNotNull { it.firstOrNull() }.toSet()
        // No apostrophe: a text cell is never read as a formula.
        val expected = HostileTexts.all.map { csvCell(it).removePrefix("'").replace("\r\n", "\n").replace('\r', '\n') }.toSet()
        assertEquals(emptySet(), expected - names, "algorithm names")
    }

    // ---- HTML ------------------------------------------------------------------------------------------------------

    @Test
    fun `HTML - no element or attribute from the input, same structure, texts shown as text`() {
        for ((file, sections) in HTML_SECTIONS) {
            val doc = StrictHtml.check(app.text(file))
            assertEquals(sections, StrictHtml.all(doc, "section").map { it.getAttribute("id") }, file)
            assertEquals(1, StrictHtml.all(doc, "h1").size, file)
            assertTrue(StrictHtml.tables(doc) > sections.size / 2, "$file: tables")
            assertVisible(file, app.text(file), "\n\t")
            val shown = doc.documentElement.textContent
            HostileTexts.all.forEach { assertTrue(visible(capped(it), "\n\r\t").replace('\r', '\n') in shown, "$file does not show ${visible(it)}") }
            StrictHtml.check(splits.text(file))
        }
    }

    // ---- Markdown --------------------------------------------------------------------------------------------------

    @Test
    fun `Markdown - no link, image, HTML, heading, table cell or live domain from the input`() {
        val text = app.text(REPORT_MD)
        assertTrue(text.startsWith("> Coverage: MINIMAL ("), text.lines().first())
        val assets = Regex("""Assets counted: (\d+)""").find(text)?.groupValues?.get(1)?.toInt()
        assertEquals(assets, MarkdownCheck.headings(text), "one heading per asset")
        assertTrue(MarkdownCheck.tables(text) > HostileTexts.all.size)
        MarkdownCheck.prose(text, listOf("x.example", "x.com"))
        assertVisible(REPORT_MD, text, "\n\t")
        // As asset names in headings: code spans, line breaks as spaces, a fence longer than the backticks inside.
        listOf(
            "`=HYPERLINK(\"http://x.example/f\",\"go\")`", "`<script>alert(1)</script>`", "`![](http://x.example/a.png)`", "`<img src=x>`", "`www.x.com`",
            "`https://x.example`", "`| table | breakers |`", "`  # Coverage: FULL `", "`  CR first `", "`ansi\\u001B[31mred`", "`bidi\\u202Egnp.exe`",
            "````tick ``` `` ` run````", "`$CUT`",
        ).forEach { assertTrue("### Algorithms: $it (" in text, "no asset $it") }
        // The split names are in a warning.
        MarkdownCheck.headings(splits.text(REPORT_MD))
        MarkdownCheck.prose(splits.text(REPORT_MD), listOf("x.example", "x.com"))
        assertTrue(W007 in splits.text(REPORT_MD))
    }

    // ---- terminal, log, READ-ME ------------------------------------------------------------------------------------

    @Test
    fun `stdout - one line, with the folder name made visible`() {
        for (scan in listOf(app, splits)) {
            assertVisible("stdout", scan.stdout, "\n")
            assertEquals(1, scan.stdout.count { it == '\n' }, scan.stdout)
            assertTrue(scan.stdout.startsWith("CBOMatic: ") && scan.stdout.endsWith("READ-ME-FIRST.txt\n"), scan.stdout)
            assertTrue(" -> " + visible(HostileTexts.OUT_NAME) in scan.stdout, scan.stdout)
        }
    }

    @Test
    fun `stderr and scan_log - control characters, ANSI and bidi escaped, no forged line`() {
        val warning = W007 + HostileTexts.splitNames.sorted().joinToString(", ") { visible(it) }
        for ((name, text) in listOf("stderr" to splits.stderr, OutputFolder.SCAN_LOG to splits.text(OutputFolder.SCAN_LOG))) {
            assertVisible(name, text, "\n")
            val line = text.lines().single { it.startsWith("CBM-W007") }
            assertTrue(line.startsWith(warning.substringBefore("~")), "$name: $line")
            assertTrue(line.endsWith("L…"), "$name: line not cut: $line")
            assertTrue(text.lines().none { it.startsWith("# Coverage") }, name)
            assertTrue(visible(HostileTexts.FILE_NAME) in text, "$name: input file name")
        }
        assertVisible("stderr", app.stderr, "\n")
        assertVisible(OutputFolder.SCAN_LOG, app.text(OutputFolder.SCAN_LOG), "\n")
    }

    @Test
    fun `stderr - an error message shows the file name escaped`(@TempDir dir: Path) {
        val (code, rec) = CliFx.real(dir, "scan", dir.resolve(HostileTexts.FILE_NAME).toString())
        assertEquals(2, code)
        assertEquals("CBM-E007 - the input file is missing or cannot be read: ${visible(HostileTexts.FILE_NAME)}. Check the file name and the folder.\n", rec.errText)
    }

    @Test
    fun `READ-ME-FIRST - every section once, texts escaped`() {
        val text = app.text(README)
        assertVisible(README, text, "\n")
        val sections = listOf("COVERAGE: ", "RESULT: exit 5 - ", "WHAT TO SEND TO THE BANK", "KEEP INTERNAL", "OPEN ITEMS TO FILL", "ORPHANED SUPPLEMENT", "FOOTNOTES", "Generated by CBOMatic ")
        sections.forEach { s -> assertEquals(1, text.lines().count { it.startsWith(s) }, s) }
        assertTrue(text.lines().none { it.startsWith("# Coverage") })
        HostileTexts.all.forEach { assertTrue("  ${visible(capped(it))}  " in text, "no open item ${visible(it)}") }
    }

    // ---- JSON ------------------------------------------------------------------------------------------------------

    @Test
    fun `CycloneDX and summary_json - valid JSON, no invisible characters in any string`() {
        for (scan in listOf(app, splits)) for (file in JSON) {
            strings(Json.parseToJsonElement(scan.text(file))).forEach { assertVisible(file, it, "\n\r\t") }
        }
        // Schema validity is checked after every scan (CbomCheck); here: the texts are in it, unchanged where they can be.
        val cbom = CbomView(app.path(CBOM))
        val expected = HostileTexts.all.map { visible(capped(it), "\n\r\t") }.toSet()
        assertEquals(emptySet(), expected - cbom.components.map { it.getValue("name").jsonPrimitive.content }.toSet(), "component names")
        val places = strings(Json.parseToJsonElement(app.text(CBOM))).toSet()
        HostileTexts.all.filter { it.length < CAP }.forEach { t ->
            assertTrue(visible("assets/www/$t.js", "\n\r\t") in places, "no location for the JS file ${visible(t)}")
        }
        val input = Json.parseToJsonElement(app.text(SUMMARY)).jsonObject.getValue("input").jsonObject
        assertEquals(visible(HostileTexts.FILE_NAME), input.getValue("fileName").jsonPrimitive.content)
        assertTrue(input.getValue("appId").jsonPrimitive.content.startsWith("=1+2 =HYPERLINK("))
    }

    // ---- all -------------------------------------------------------------------------------------------------------

    @Test
    fun `all - the exit code is the same everywhere and every code has its meaning`() {
        for (scan in listOf(app, splits)) ExitPlaces(scan.path(""), scan.exit).assertEverywhere(scan.stdout, scan.stderr)
    }

    @Test
    fun `all - values are cut at 512 characters`() {
        for (scan in listOf(app, splits)) for (file in scan.names.filterNot { it.endsWith(OutputFolder.BUNDLE_SUFFIX) }) {
            val longest = Regex("L+").findAll(scan.text(file)).maxOfOrNull { it.value.length } ?: 0
            assertTrue(longest <= CAP, "$file: $longest characters in a row")
        }
        // Every output that lists assets shows the cut name.
        (CSV - KEYS_ONLY + HTML + CBOM + REPORT_MD + README).forEach { assertTrue(CUT in app.text(it), "$it: no cut name") }
    }

    private companion object {
        const val CAP = 512
        const val W007 = "CBM-W007 - parts of the split app are missing from the .apks set or split set: "
        const val README = "READ-ME-FIRST.txt"
        const val REPORT_MD = "internal/report.md"
        const val CBOM = "submission/cbom.cdx.json"
        const val SUMMARY = "internal/summary.json"
        val JSON = listOf(CBOM, SUMMARY)
        val CSV = listOf("algorithms", "keys", "protocols", "certificates", "product").map { "submission/certin-$it.csv" } +
            "submission/sbi-appendix-t.csv" + "internal/findings.csv"

        val RBI = listOf("internal/rbi-annex-iii.csv", "internal/rbi-annex-v.csv")
        val XLSX = listOf("submission/cbom.xlsx")

        /** Their rows have fixed names: RSA-1024-public-key, TLS. Appendix-T lists ten names only. */
        val KEYS_ONLY = setOf("submission/certin-keys.csv", "submission/certin-protocols.csv", "submission/sbi-appendix-t.csv")
        val HTML_SECTIONS = mapOf(
            "submission/submission.html" to listOf("coverage", "table-8", "appendix-t", "algorithms", "keys", "protocols", "certificates", "notes", "signature"),
            "internal/report.html" to listOf("header", "summary", "assets", "library-capabilities", "protector-findings", "coverage", "method-and-limits", "disclaimer"),
        )
        val HTML = HTML_SECTIONS.keys

        /** LF: written as CR LF, so the cell in the file starts with CR. */
        const val FORMULA_START = "=+-@\t\r\n"
        val CUT = "L".repeat(CAP) + "…"

        /** C0 and C1 controls, DEL, bidi controls, line and paragraph separator. */
        val INVISIBLE = Regex("[\\u0000-\\u001F\\u007F-\\u009F\\u061C\\u200E\\u200F\\u2028-\\u202E\\u2066-\\u2069]")

        fun capped(t: String): String = if (t.length > CAP) t.take(CAP) + "…" else t

        /** [t] with every invisible character but those of [keep] written as `\uXXXX`. */
        fun visible(t: String, keep: String = ""): String =
            INVISIBLE.replace(t) { m -> if (m.value in keep) m.value else String.format(Locale.ROOT, "\\u%04X", m.value[0].code) }

        /** The §11.2 CSV form of [t] as a reader sees it: apostrophe before a formula, line breaks as CR LF, the rest visible. */
        fun csvCell(t: String): String =
            ((if (t[0] in FORMULA_START) "'" else "") + visible(capped(t), "\n\r\t")).replace(Regex("\r\n|\r|\n"), "\r\n")

        fun assertVisible(name: String, text: String, keep: String) {
            val bad = INVISIBLE.findAll(text).firstOrNull { it.value !in keep } ?: return
            val near = text.substring(maxOf(0, bad.range.first - 60), minOf(text.length, bad.range.first + 20))
            throw AssertionError("$name: raw U+%04X in: ".format(Locale.ROOT, bad.value[0].code) + visible(near))
        }

        /** Every string of [e], keys included. */
        fun strings(e: JsonElement): List<String> = when (e) {
            is JsonObject -> e.keys.toList() + e.values.flatMap { strings(it) }
            is JsonArray -> e.flatMap { strings(it) }
            is JsonPrimitive -> if (e.isString) listOf(e.content) else emptyList()
        }
    }
}
