package dev.cbomatic.cli

import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource

/**
 * NFR-3, §10 #3: every hand-made hostile input ends with its expected exit code, diagnostics, coverage and findings;
 * never exit 3, never a hang (`--timeout 5m` would show as `TIMED_OUT`), nothing written outside the private temp dir
 * and the output folder, and never more inflated bytes than the limits allow.
 */
class HostileFixturesTest {
    @TempDir
    lateinit var dir: Path

    @ParameterizedTest
    @EnumSource(HostileFixture::class)
    fun `hostile input has its expected outcome`(fixture: HostileFixture) {
        val want = fixture.expected
        val scan = HostileScan(dir)
        val (code, rec) = scan.run(fixture.build(), fixture.fileName, fixture.options + listOf("--timeout", "5m"))
        scan.assertNothingElseWritten()
        if (want.error != null) {
            assertEquals(want.exit, code, rec.errText)
            val line = rec.errText.trim().lines().last()
            assertTrue(line.startsWith(want.error.first + " ") && line.contains(want.error.second), line)
            assertTrue(!Files.exists(scan.out), "exit 2 writes no outputs")
            ExitPlaces.assertNoBareCode("stderr", rec.errText)
            return
        }
        assertTrue(Files.isRegularFile(scan.out.resolve("internal/summary.json")), "exit $code without outputs: ${rec.errText}")
        val got = SummaryView.read(scan.out.resolve("internal/summary.json"))
        val findings = scan.text("internal/findings.csv").lines()
        val cbom = CbomView(scan.out.resolve("submission/cbom.cdx.json"))
        val outputs = scan.outputs()
        val automatic = setOf("CBM-W003", "CBM-W010")
        val inflated = scan.logged("inflated bytes: ").single().toLong()
        assertAllEqual(
            fixture.name,
            Triple("exit code", want.exit, code),
            Triple("exit code in summary.json", want.exit, got.exitCode),
            Triple("coverage level", want.level, got.level),
            Triple("diagnostics", want.diagnostics, got.diagnostics),
            Triple("signals", want.signals, got.signals),
            Triple("warnings", want.warnings, got.warnings - automatic),
            Triple("missing findings", emptyList<Any>(), want.findings.filterNot { (rule, text) -> findings.any { ",$rule," in it && text in it } }),
            Triple("missing capabilities, CBOM has ${cbom.capabilities}", emptyList<Any>(), want.capabilities - cbom.capabilities.toSet()),
            Triple("must not appear", emptyList<Any>(), want.absent.filter { a -> outputs.values.any { a in it } }),
            Triple("application named", want.packageName, want.packageName?.let { cbom.subject["name"]?.jsonPrimitive?.content }),
            Triple("inflated $inflated is within ${want.maxInflated}", true, inflated <= want.maxInflated),
        )
        ExitPlaces(scan.out, code).assertEverywhere(rec.out.toString(), rec.errText)
    }
}
