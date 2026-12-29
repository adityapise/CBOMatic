package dev.cbomatic.cli

import dev.cbomatic.outputs.csv.StrictCsv
import dev.cbomatic.outputs.xlsx.StrictXlsx
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import org.junit.jupiter.api.io.TempDir

/** `--format xlsx` through the installed launcher, on the demo bank app (X01). */
class XlsxEndToEndTest {
    @TempDir
    lateinit var dir: Path

    private fun scan(out: String, vararg options: String): Path {
        val run = InstalledCli(dir).run("scan", ZooFixtures.bin.resolve(Golden.DEMO_BANK.artefact).toString(), "-o", out, "--reproducible", "--as-of", "2027-04-16", *options)
        assertEquals(out, dir.resolve(out).takeIf { Files.exists(it.resolve("READ-ME-FIRST.txt")) }?.fileName?.toString(), run.stderr)
        return dir.resolve(out)
    }

    private fun workbook(out: Path): ByteArray = Files.readAllBytes(out.resolve("submission/cbom.xlsx"))

    @Test
    fun `the workbook holds the cells of the CSV files, and one and four jobs give the same bytes`() {
        val one = scan("one", "--format", "all,xlsx", "--jobs", "1")
        val four = scan("four", "--format", "all,xlsx", "--jobs", "4")
        assertContentEquals(workbook(one), workbook(four))
        assertContentEquals(workbook(four), workbook(scan("again", "--format", "all,xlsx", "--jobs", "4")))
        val sheets = StrictXlsx.sheets(workbook(one))
        for ((sheet, file) in SHEETS) {
            val csv = StrictCsv.parse(Files.readAllBytes(one.resolve("submission/$file")))
            // A CSV cell that would start a formula has an apostrophe; a text cell of a workbook needs none.
            val expected = csv.map { row -> row.map { c -> (if (FORMULA.containsMatchIn(c)) c.drop(1) else c).replace("\r\n", "\n") } }
            assertEquals(expected, sheets.getValue(sheet), sheet)
        }
        assertFalse(Files.exists(scan("all").resolve("submission/cbom.xlsx")), "all does not write the workbook")
    }

    private companion object {
        val FORMULA = Regex("^'[=+\\-@\t\r\n]")
        val SHEETS = mapOf(
            "Appendix-T" to "sbi-appendix-t.csv", "Algorithms" to "certin-algorithms.csv", "Keys" to "certin-keys.csv",
            "Protocols" to "certin-protocols.csv", "Certificates" to "certin-certificates.csv", "Product" to "certin-product.csv",
        )
    }
}
