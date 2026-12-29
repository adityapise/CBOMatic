package dev.cbomatic.cli

import dev.cbomatic.outputs.DefaultOutputSuite
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource

/**
 * §5.7 "Where it appears", §10 #9: one app per coverage level, scanned through the installed launcher; the level is in
 * every output and on stdout. `ExitCodeEndToEndTest` repeats the check for each of its runs.
 */
class CoverageEverywhereTest {
    @TempDir
    lateinit var dir: Path

    enum class Level(val app: GateApp, val exit: Int, val signals: Set<String>) {
        FULL(GateApp.FULL, 0, setOf()),
        REDUCED(GateApp.STRENC, 0, setOf("OBF-DECRYPTOR", "OBF-STRINGS")),
        MINIMAL(GateApp.PACKER, 5, setOf("MANIFEST-CLASSES-MISSING", "PROTECTOR-GENERIC", "DYNAMIC-LOAD", "CODE-SHARE")),
    }

    private val out: Path get() = dir.resolve("out")

    /** Scans the app of [level] into [out]; returns the stdout line. */
    private fun scan(level: Level, vararg options: String): String {
        Files.write(dir.resolve(level.app.fileName), level.app.build())
        val run = InstalledCli(dir).run("scan", level.app.fileName, "-o", "out", "--format", "all,rbi,xlsx", *options)
        assertEquals(level.exit, run.code, run.stderr)
        return run.resultLine()
    }

    private fun summary() = SummaryView.read(out.resolve("internal/summary.json"))

    @ParameterizedTest
    @EnumSource(Level::class)
    fun `the level is in every output`(level: Level) {
        val line = scan(level)
        val s = summary()
        assertEquals(level.name, s.level)
        assertEquals(level.signals, s.signals)
        assertEquals(level != Level.FULL, "CBM-W003" in s.warnings)
        CoveragePlaces(out, level.name, s.codeBytesShare).assertEverywhere(line)
        assertTrue(Files.exists(out.resolve("internal/rbi-annex-v.csv")), "the opt-in files are in this scan")
    }

    /** The other two CSV layouts have their own columns and rows. */
    @ParameterizedTest
    @EnumSource(Level::class)
    fun `the level is in every row of the full columns and the per-asset form`(level: Level) {
        val line = scan(level, "--submission-columns", "full", "--appendix-t", "per-asset")
        CoveragePlaces(out, level.name, summary().codeBytesShare).assertEverywhere(line)
    }

    @Test
    fun `every output of the tool is checked, and the check sees a wrong level in each`() {
        val line = scan(Level.REDUCED)
        val places = CoveragePlaces(out, "REDUCED", summary().codeBytesShare)
        assertEquals(DefaultOutputSuite().ownedFiles.sorted(), places.checks.keys.sorted(), "an output without a coverage check")
        for ((file, check) in places.checks) {
            val path = out.resolve(file)
            // ISO 8859-1 keeps every byte of the workbook; its entries are stored, so the text is there as it is.
            val charset = if (file.endsWith(".xlsx")) Charsets.ISO_8859_1 else Charsets.UTF_8
            val text = Files.readString(path, charset)
            assertTrue("REDUCED" in text, file)
            Files.writeString(path, text.replace("REDUCED", "MINIMAL"), charset)
            assertFailsWith<AssertionError>("$file: a wrong level is not seen") { check(file) }
            Files.writeString(path, text, charset)
            check(file)
        }
        assertFailsWith<AssertionError> { places.assertStdout(line.replace("REDUCED", "MINIMAL")) }
    }
}
