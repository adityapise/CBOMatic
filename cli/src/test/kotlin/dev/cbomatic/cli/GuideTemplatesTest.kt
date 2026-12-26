package dev.cbomatic.cli

import dev.cbomatic.outputs.FrozenFieldNames
import dev.cbomatic.outputs.csv.CsvLayout
import dev.cbomatic.outputs.csv.CsvWriter
import dev.cbomatic.outputs.csv.StrictCsv
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The blank templates in `docs/guide/templates/` and the two field-mapping pages (DESIGN §3.9, JAN02). Every name comes
 * from `spikes/results/M0-13-fields.yaml`. This test also writes the CSV files:
 * `./gradlew :cli:test --tests "*GuideTemplatesTest" -PupdateGoldens`.
 */
class GuideTemplatesTest {
    private val guide: Path = CliFx.repoRoot.resolve("docs").resolve("guide")
    private val folder: Path = guide.resolve("templates")
    private val submission: Path = Golden.DEMO_BANK.dir.resolve("submission")

    /** Template file to all its rows. */
    private val templates: Map<String, List<List<String>>> = buildMap {
        put(PRODUCT, notes("$CERT_IN, Table 8") + listOf(listOf("Element", "Value")) + (FrozenFieldNames.table8 + "List").map { listOf(it, "") })
        for ((group, fields) in FrozenFieldNames.table9) put(table9File(group), notes("$CERT_IN, Table 9") + listOf(fields))
        val form = FrozenFieldNames.appendixTGroups.flatMap { (sr, type, fields) ->
            listOf(listOf(sr, type, "", "")) + fields.mapIndexed { i, field -> listOf("$sr${i + 1}", "", field, "") }
        }
        put(APPENDIX_T, notes("SBI Appendix-T (CBOM format, RFP ${CsvLayout.DEFAULT.sbiAppendixT.rfp})") + listOf(FrozenFieldNames.appendixTColumns) + form)
    }

    init {
        // Before every test, because the order of the tests is not fixed.
        if (Goldens.updating) for ((file, rows) in templates) Files.write(folder.resolve(file), CsvWriter.encode(rows))
    }

    private fun table9File(group: String): String = "certin-table9-${group.lowercase(Locale.ROOT)}.csv"

    /** Rows 1 and 2, so that the header is in row 3 as in the files of the tool (A.7). */
    private fun notes(layout: String): List<List<String>> = listOf(
        listOf(
            "# Blank template, to be filled in by hand. Field layout follows $layout. " +
                "This template is not from CERT-In, SBI or any other bank, and none of them has endorsed it.",
        ),
        listOf(
            "# Product: [product name, version name and version code]. Scanned file: [file name], SHA-256 [hash]. " +
                "Date: [date]. Filled in by: [name].",
        ),
    )

    private fun template(file: String): List<List<String>> = StrictCsv.parse(Files.readAllBytes(folder.resolve(file)))

    /** The rows of a file that the tool wrote, from the header on. */
    private fun output(file: String): List<List<String>> = StrictCsv.parse(Files.readAllBytes(submission.resolve(file))).drop(NOTES)

    @Test
    fun `the CSV files have the names of M0-13-fields_yaml, a BOM and CR LF`() {
        for ((file, rows) in templates) {
            // StrictCsv fails without the BOM, on a bare LF and without CR LF at the end.
            assertEquals(rows, template(file), file)
            assertContentEquals(CsvWriter.encode(rows), Files.readAllBytes(folder.resolve(file)), file)
        }
    }

    @Test
    fun `the Table 9 headers are the headers of the tool without its own columns`() {
        for (group in FrozenFieldNames.table9.keys) {
            val header = output("certin-${group.lowercase(Locale.ROOT)}.csv").first()
            val fields = template(table9File(group))[NOTES]
            assertEquals(fields, header.take(fields.size), group)
            assertTrue(header.drop(fields.size).all { it.startsWith(OWN) }, group)
        }
    }

    @Test
    fun `the Table 8 and Appendix-T rows are the rows of the tool without its own rows and columns`() {
        val product = output("certin-product.csv").takeWhile { it.isNotEmpty() }.map { it.first() }.filterNot { it.startsWith(OWN) }
        assertEquals(product, template(PRODUCT).drop(NOTES).map { it.first() })
        val inventory = CsvLayout.DEFAULT.sbiAppendixT.inventoryGroup.sr
        val form = output("sbi-appendix-t.csv").takeWhile { it.first() != inventory }
        val blank = template(APPENDIX_T).drop(NOTES)
        assertEquals(form.first().filterNot { it.startsWith(OWN) }, blank.first())
        assertEquals(form.map { it.take(3) }, blank.map { it.take(3) })
    }

    @Test
    fun `both field-mapping pages have every Table 9 field once, in order, and no empty cell`() {
        for (page in listOf("docs/guide/field-mapping.md", "docs/field-mapping.md")) {
            val text = Files.readString(CliFx.repoRoot.resolve(page))
            for ((group, fields) in FrozenFieldNames.table9) {
                val table = text.substringAfter("\n## Table 9: $group\n").lines().dropWhile { !it.startsWith("|") }.takeWhile { it.startsWith("|") }
                // Without the header and the separator.
                val rows = table.drop(2).map { line -> line.removePrefix("|").removeSuffix("|").split(" | ").map { it.trim() } }
                assertEquals(fields, rows.map { it.first() }, "$page: $group")
                assertTrue(rows.all { row -> row.size == 3 && row.all { it.isNotEmpty() } }, "$page: $group")
            }
        }
    }

    @Test
    fun `the README names every file and has the licence sentence, and the guide links to it`() {
        val readme = Files.readString(folder.resolve("README.md"))
        val licence = "These templates are licensed under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/). " +
            "You may use, change and share them if you credit the author, Aditya Pise."
        assertTrue(licence in readme.replace(Regex("\\s+"), " "))
        assertContentEquals(Files.readAllBytes(guide.resolve("LICENSE.txt")), Files.readAllBytes(folder.resolve("LICENSE.txt")))
        val named = Regex("(?m)^\\| `([^`]+)`").findAll(readme).map { it.groupValues[1] }.toSet()
        assertEquals(templates.keys + WORKBOOK, named)
        // The workbook is made from the CSV files outside the build (spikes/jan-templates/make_xlsx.py), so it may be missing.
        val files = Files.list(folder).use { list -> list.map { it.fileName.toString() }.toList() }.toSet()
        assertEquals(templates.keys + "README.md" + "LICENSE.txt", files - WORKBOOK)
        assertTrue("](templates/README.md)" in Files.readString(guide.resolve("cert-in-cbom-android-vendors.md")))
    }

    /** [DocsWordingTest] does not read CSV files. The product name stays out while the name check (L2) is open (§3.9). */
    @Test
    fun `no banned word, no address and no product name in the templates and the page for filling them in`() {
        val pages = (templates.keys + "README.md").map { folder.resolve(it) } + listOf(guide.resolve("field-mapping.md"))
        val patterns = listOf(BANNED_WORDS, Regex("(?i)cbomatic|droidcbom"), Regex("[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\\.[A-Za-z.]+"))
        val hits = pages.flatMap { page ->
            val text = Files.readString(page)
            patterns.flatMap { it.findAll(text) }.map { "${page.fileName}: ${it.value}" }
        }
        assertEquals(emptyList(), hits)
    }

    private companion object {
        const val PRODUCT = "certin-table8-product.csv"
        const val APPENDIX_T = "sbi-appendix-t.csv"
        const val WORKBOOK = "certin-cbom-templates.xlsx"
        const val CERT_IN = "CERT-In Technical Guidelines on SBOM/QBOM/CBOM/AIBOM/HBOM v2.0"

        /** The mark of the tool's own columns and rows (A.7). */
        const val OWN = "[CBOMatic]"

        /** The rows above the header. */
        const val NOTES = 2
    }
}
