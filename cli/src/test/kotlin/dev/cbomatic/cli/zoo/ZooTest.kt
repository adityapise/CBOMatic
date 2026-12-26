package dev.cbomatic.cli.zoo

import dev.cbomatic.cli.ZooFixtures
import java.nio.file.Files
import java.nio.file.Path
import java.time.LocalDate
import kotlin.io.path.isRegularFile
import kotlin.io.path.name
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.TestFactory
import org.junit.jupiter.api.TestInstance

/**
 * The zoo test (DESIGN §10 #1/#5, A.11): scans every artefact in `fixtures/bin` (or `-PzooDir`) and applies the A.11
 * rules of its expected.yaml. Tagged "zoo": out of `test`/`check` (owner decision T02, option b); run it with
 * `./gradlew :cli:zooTest`. Writes `build/reports/zoo/recall.csv` and `recall-summary.txt` (per-field recall, printed
 * by the task) even when artefacts fail.
 */
@Tag("zoo")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class ZooTest {
    private val rows = mutableListOf<RecallRow>()
    private val zooDir: Path = System.getProperty(ZOO_DIR)?.let { Path.of(it) } ?: ZooFixtures.bin
    private val reportFile: Path = System.getProperty(REPORT)?.let { Path.of(it) }
        ?: ZooFixtures.repoRoot.resolve("build").resolve("reports").resolve("zoo").resolve("recall.csv")

    /** The weekly job scans freshly built artefacts whose hashes differ from the lock (A.11): no SHA-256 check there. */
    private val prebuilt: Boolean = zooDir.toAbsolutePath().normalize() == ZooFixtures.bin.toAbsolutePath().normalize()

    @TestFactory
    fun `every zoo artefact matches its expected yaml`(): List<DynamicTest> {
        val artefacts = Files.list(zooDir).use { s ->
            s.filter { it.isRegularFile() && !it.name.endsWith(".mapping.txt") }.sorted(compareBy { it.name }).toList()
        }
        assertTrue(artefacts.isNotEmpty(), "no artefacts in $zooDir")
        return artefacts.map { a -> DynamicTest.dynamicTest(a.name) { checkArtefact(a) } }
    }

    private fun checkArtefact(a: Path) {
        val yaml = ZooFixtures.expected.resolve("${a.name}.expected.yaml")
        assertTrue(Files.isRegularFile(yaml), "${a.name}: no fixtures/expected/${a.name}.expected.yaml")
        val expected = ExpectedYaml.load(yaml)
        assertEquals(a.name, expected.artefact, "${yaml.name}: artefact")
        if (prebuilt) assertEquals(expected.sha256, ZooFixtures.sha256(a), "${a.name}: SHA-256 differs from expected.yaml (${ZooFixtures.REGENERATE})")
        val debug = "debug" in a.name
        val scan = ZooScanner.scan(a, AS_OF)
        InventoryDump.write(reportFile.parent, a.name, scan.inventory)
        val result = ZooChecker(expected, scan.inventory, debug, scan.unknownSigningBlocks).check()
        rows += result.rows
        if (result.failures.isNotEmpty()) {
            fail("${a.name}: ${result.failures.size} problem(s)\n" + result.failures.joinToString("\n") { "  $it" })
        }
    }

    @AfterAll
    fun writeRecall() {
        RecallCsv.write(reportFile, rows)
        RecallCsv.writeSummary(reportFile.resolveSibling(SUMMARY), rows)
    }

    internal companion object {
        /** Evaluation date of every zoo scan (A.11 case 050, goldens). */
        val AS_OF: LocalDate = LocalDate.of(2027, 4, 16)
        private const val ZOO_DIR = "cbomatic.zoo.dir"
        private const val REPORT = "cbomatic.zoo.report"

        /** Per-field recall next to recall.csv; the zooTest task prints it (FIX04). */
        const val SUMMARY: String = "recall-summary.txt"
    }
}
