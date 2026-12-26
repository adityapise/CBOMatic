package dev.cbomatic.cli

import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource

private const val NONE = "--fail-on-coverage=none"
private const val GATE_REDUCED = "--fail-on-coverage=reduced"
private const val HIGH = "--fail-on=high"
private const val ALLOW = "--allow-partial"
private const val FULL = "FULL"
private const val REDUCED = "REDUCED"
private const val MINIMAL = "MINIMAL"
private const val PARTIAL = "PARTIAL"

/**
 * §4.5, A.6: the exit code of real runs through the installed launcher, with every reason in `exit.reasons` of
 * `summary.json`, and for each run with outputs the coverage level in every place of §5.7. `ExitCodeDeciderTest` checks
 * all combinations of the same table without a scan, including 3 over 2, which no real run can show (an input error is
 * found before anything is written).
 */
class ExitCodeEndToEndTest {
    @TempDir
    lateinit var dir: Path

    /** [level] null: the level depends on how far the child got before it was killed. */
    enum class Case(val app: GateApp, val exit: Int, val level: String?, val reasons: List<String>, vararg val options: String) {
        FULL_APP(GateApp.FULL, 0, FULL, listOf()),
        FULL_APP_STRICTEST_COVERAGE_GATE(GateApp.FULL, 0, FULL, listOf(), GATE_REDUCED),
        FULL_APP_NO_HIGH_HIT(GateApp.FULL, 0, FULL, listOf(), HIGH),

        PACKER_DEFAULT_GATE(GateApp.PACKER, 5, MINIMAL, listOf("COVERAGE_MINIMAL")),
        PACKER_GATE_REDUCED(GateApp.PACKER, 5, MINIMAL, listOf("COVERAGE_MINIMAL"), GATE_REDUCED),
        PACKER_GATE_NONE(GateApp.PACKER, 0, MINIMAL, listOf(), NONE),

        STRENC_DEFAULT_GATE(GateApp.STRENC, 0, REDUCED, listOf()),
        STRENC_GATE_REDUCED(GateApp.STRENC, 5, REDUCED, listOf("COVERAGE_REDUCED"), GATE_REDUCED),
        STRENC_GATE_NONE(GateApp.STRENC, 0, REDUCED, listOf(), NONE),

        HIGH_HIT_GATE_OFF(GateApp.HIGH, 0, FULL, listOf()),
        HIGH_HIT_GATE_CRITICAL(GateApp.HIGH, 0, FULL, listOf(), "--fail-on=critical"),
        HIGH_HIT_GATE_HIGH(GateApp.HIGH, 1, FULL, listOf("FAIL_ON_HIGH"), HIGH),
        HIGH_HIT_GATE_INFO(GateApp.HIGH, 1, FULL, listOf("FAIL_ON_HIGH"), "--fail-on=info"),

        PARTIAL_SCAN(GateApp.PARTIAL, 4, REDUCED, listOf(PARTIAL)),
        PARTIAL_ALLOWED(GateApp.PARTIAL, 0, REDUCED, listOf(PARTIAL), ALLOW),
        PARTIAL_ALLOWED_COVERAGE(GateApp.PARTIAL, 5, REDUCED, listOf(PARTIAL, "COVERAGE_REDUCED"), ALLOW, GATE_REDUCED),
        PARTIAL_ALLOWED_HIT(GateApp.PARTIAL_HIGH, 1, REDUCED, listOf(PARTIAL, "FAIL_ON_HIGH"), ALLOW, HIGH),

        /** `--max-entries` stops the scan before any unit ran: partial and MINIMAL at once. */
        ABORTED(GateApp.FULL, 4, MINIMAL, listOf(PARTIAL, "COVERAGE_MINIMAL"), "--max-entries=1"),
        ABORTED_ALLOWED(GateApp.FULL, 5, MINIMAL, listOf(PARTIAL, "COVERAGE_MINIMAL"), "--max-entries=1", ALLOW),

        FOUR_BEFORE_FIVE_AND_ONE(GateApp.PARTIAL_HIGH, 4, REDUCED, listOf(PARTIAL, "COVERAGE_REDUCED", "FAIL_ON_HIGH"), GATE_REDUCED, HIGH),
        FIVE_BEFORE_ONE_PARTIAL_ALLOWED(GateApp.PARTIAL_HIGH, 5, REDUCED, listOf(PARTIAL, "COVERAGE_REDUCED", "FAIL_ON_HIGH"), GATE_REDUCED, HIGH, ALLOW),
        FIVE_BEFORE_ONE(GateApp.STRENC_HIGH, 5, REDUCED, listOf("COVERAGE_REDUCED", "FAIL_ON_HIGH"), GATE_REDUCED, HIGH),
        ONE_WITHOUT_COVERAGE_GATE(GateApp.STRENC_HIGH, 1, REDUCED, listOf("FAIL_ON_HIGH"), NONE, HIGH),

        CHILD_KILLED(GateApp.SLOW, 4, null, listOf(PARTIAL), "--timeout=1s", NONE),
        CHILD_KILLED_ALLOWED(GateApp.SLOW, 0, null, listOf(PARTIAL), "--timeout=1s", NONE, ALLOW),
    }

    /** Exit 2 beats every other gate, and nothing is written. */
    enum class UsageCase(val app: GateApp, val message: String, vararg val options: String) {
        AAR(GateApp.AAR, "CBM-E002 - AAR/JAR files cannot be scanned yet; ", GATE_REDUCED, "--fail-on=info"),
        JAR(GateApp.JAR, "CBM-E002 - AAR/JAR files cannot be scanned yet; "),
        BAD_OPTION(GateApp.PARTIAL_HIGH, "CBM-E012 - an option or its value is not valid: --as-of: ", "--as-of=today", GATE_REDUCED, HIGH),
    }

    private fun scan(app: GateApp, vararg options: String, meanwhile: (Process) -> Unit = {}): InstalledCli.Run {
        Files.write(dir.resolve(app.fileName), app.build())
        return InstalledCli(dir).run("scan", app.fileName, "-o", OUT, *options, meanwhile = meanwhile)
    }

    @ParameterizedTest
    @EnumSource(Case::class)
    fun `runs with outputs`(case: Case) {
        val run = scan(case.app, *case.options)
        val out = dir.resolve(OUT)
        assertTrue(Files.isRegularFile(out.resolve(SUMMARY)), "exit ${run.code} without outputs: ${run.stderr}")
        val got = SummaryView.read(out.resolve(SUMMARY))
        val cbom = CbomView(out.resolve("submission/cbom.cdx.json"))
        assertAllEqual(
            case.name,
            Triple("exit code", case.exit, run.code),
            Triple("exit code in summary.json", case.exit, got.exitCode),
            Triple("reasons", case.reasons, got.exitReasons),
            Triple("level", case.level ?: got.level, got.level),
            Triple("scanComplete", (PARTIAL !in case.reasons).toString(), cbom.metadataProperty("scanComplete")),
            Triple("deterministic", (case.app != GateApp.SLOW).toString(), cbom.metadataProperty("deterministic")),
            Triple("CBM-W010", PARTIAL in case.reasons, "CBM-W010" in got.warnings),
        )
        val line = run.resultLine()
        InstalledCli.assertResultLine(line, case.exit, "$OUT/READ-ME-FIRST.txt")
        CoveragePlaces(out, got.level, got.codeBytesShare).assertEverywhere(line)
        ExitPlaces(out, case.exit).assertEverywhere(run.stdout, run.stderr)
    }

    @ParameterizedTest
    @EnumSource(UsageCase::class)
    fun `exit 2 - one message, no outputs`(case: UsageCase) {
        val run = scan(case.app, *case.options)
        assertEquals(2, run.code, run.stderr)
        assertEquals("", run.stdout)
        assertTrue(run.stderr.trim().lines().last().startsWith(case.message), run.stderr)
        ExitPlaces.assertNoBareCode("stderr", run.stderr)
        assertTrue(!Files.exists(dir.resolve(OUT)), "exit 2 writes no outputs")
    }

    /**
     * An output that cannot be renamed into place: a folder with a file in it takes the place of `submission.html` once
     * the scan runs (`job.json` is written after the check of the output folder and before the child starts). The other
     * gates would give 4, 5 and 1.
     */
    @Test
    fun `exit 3 - an output stays unwritable after the retries`() {
        val temp = Files.createDirectories(dir.resolve("temp"))
        val blocker = dir.resolve(OUT).resolve("submission").resolve("submission.html")
        val run = scan(GateApp.PARTIAL_HIGH, GATE_REDUCED, HIGH, "--temp-dir", temp.toString()) { process ->
            while (process.isAlive && !jobWritten(temp)) Thread.sleep(POLL_MS)
            Files.createDirectories(blocker)
            Files.write(blocker.resolve("keep"), ByteArray(1))
        }
        assertE010(run, "submission/submission.html")
        assertEquals(listOf("submission/submission.html/keep"), HostileScan.files(dir.resolve(OUT)), "exit 3 leaves no outputs (§4.5)")
    }

    @Test
    fun `exit 3 - the output folder cannot be created`() {
        Files.write(dir.resolve("file"), ByteArray(1))
        Files.write(dir.resolve(GateApp.FULL.fileName), GateApp.FULL.build())
        val run = InstalledCli(dir).run("scan", GateApp.FULL.fileName, "-o", "file/out")
        assertE010(run, "out")
    }

    private fun assertE010(run: InstalledCli.Run, path: String) {
        assertEquals(3, run.code, run.stderr)
        assertEquals("", run.stdout)
        val message = "CBM-E010 - an output file could not be written (often antivirus or OneDrive holding it): $path. " +
            "Close programs using the folder and run again, or write to a local folder outside OneDrive."
        assertEquals(message, run.stderr.trim().lines().last())
        ExitPlaces.assertNoBareCode("stderr", run.stderr)
    }

    private fun jobWritten(temp: Path): Boolean =
        Files.newDirectoryStream(temp).use { scans -> scans.any { Files.exists(it.resolve("job.json")) } }

    private companion object {
        const val OUT = "out"
        const val SUMMARY = "internal/summary.json"
        const val POLL_MS = 5L
    }
}
