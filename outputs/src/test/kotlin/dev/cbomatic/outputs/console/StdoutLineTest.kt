package dev.cbomatic.outputs.console

import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.Inventory
import dev.cbomatic.api.RunExit
import dev.cbomatic.api.exit
import dev.cbomatic.outputs.DefaultOutputSuite
import dev.cbomatic.outputs.Fx
import dev.cbomatic.outputs.report.ScanCounts
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class StdoutLineTest {
    private fun withSignals(level: CoverageLevel, exit: Int, vararg signals: CoverageSignal): Inventory {
        val inv = Fx.inventory(level = level)
        return inv.copy(coverage = inv.coverage.copy(signals = signals.toList()), runInfo = inv.runInfo.copy(exitCode = exit))
    }

    @Test
    fun `grammar of A_10 with counts as in summary json`() {
        val inv = Fx.inventory()
        val n = ScanCounts(inv).counted.size
        assertEquals("CBOMatic: $n assets, 1 critical, 1 high; coverage FULL", StdoutLine.head(inv))
        assertEquals(StdoutLine.head(inv), DefaultOutputSuite().resultLine(inv))
    }

    @Test
    fun `the final exit with its meaning and the path are appended, with backslashes on Windows`() {
        val inv = Fx.inventory()
        val path = "cbomatic-out\\com.x_123_20270416\\READ-ME-FIRST.txt"
        val line = StdoutLine.complete(StdoutLine.head(inv), inv.runInfo.exit, path)
        assertTrue(line.endsWith("; exit 0 - OK: the scan finished and no check failed -> $path"), line)
        val missing = StdoutLine.complete(StdoutLine.head(inv), RunExit(3, emptyList(), listOf("internal/scan.log")), path)
        assertTrue(missing.endsWith("; exit 3 - internal/scan.log could not be written; the CBOM and reports are complete -> $path"), missing)
    }

    @Test
    fun `at most two signal details in model order, notes skipped, protector by name`() {
        val inv = withSignals(
            CoverageLevel.REDUCED, 0,
            CoverageSignal("NOTE-ONLY", "high-entropy asset", null, emptyList()),
            CoverageSignal("OBFUSCATION", "obfuscation indicators above threshold", CoverageLevel.REDUCED, emptyList()),
            CoverageSignal("PROTECTOR-NAMED:DexGuard", "", CoverageLevel.REDUCED, emptyList()),
            CoverageSignal("ZZ-LATE", "third detail", CoverageLevel.REDUCED, emptyList()),
        )
        assertEquals(
            "coverage REDUCED (obfuscation indicators above threshold; protector: DexGuard)",
            StdoutLine.head(inv).substringAfter("high; "),
        )
    }

    @Test
    fun `the two signals that set the level are shown, not the first two`() {
        val inv = withSignals(
            CoverageLevel.MINIMAL, 0,
            CoverageSignal("DEX-IN-ARCHIVE", "packed code", CoverageLevel.REDUCED, emptyList()),
            CoverageSignal("DEX-OTHER-NAME", "renamed code", CoverageLevel.REDUCED, emptyList()),
            CoverageSignal("PROTECTOR-NAMED:DexGuard", "", CoverageLevel.MINIMAL, emptyList()),
        )
        assertEquals("coverage MINIMAL (packed code; protector: DexGuard)", StdoutLine.head(inv).substringAfter("high; "))
    }

    @Test
    fun `a cross-platform app leads with the framework sentence`() {
        val inv = withSignals(
            CoverageLevel.MINIMAL, 5,
            CoverageSignal("CODE-SHARE-LOW", "12.00% of code bytes analysed", CoverageLevel.MINIMAL, emptyList()),
            CoverageSignal("FRAMEWORK-FLUTTER", "libapp.so", CoverageLevel.MINIMAL, emptyList()),
        )
        val head = StdoutLine.head(inv)
        assertTrue(
            head.endsWith("coverage MINIMAL (Flutter app: Dart code not analysed; low coverage is expected, see READ-ME-FIRST.txt; 12.00% of code bytes analysed)"),
            head,
        )
    }

    @Test
    fun `exactly one line, whatever the input holds`() {
        val evil = "a\nb\r\nc\u001b[31md\u2028e\u0085f\u202Eg"
        val inv = withSignals(CoverageLevel.REDUCED, 0, CoverageSignal("X", evil, CoverageLevel.REDUCED, emptyList()))
        val line = StdoutLine.complete(StdoutLine.head(inv), inv.runInfo.exit, "out\n/READ-ME-FIRST.txt")
        assertEquals(1, line.lines().size, line)
        listOf('\n', '\r', '\u001b', '\u2028', '\u0085', '\u202E').forEach { assertFalse(line.contains(it), "char ${it.code}") }
        assertTrue(line.contains("a\\u000Ab"), line)
        assertEquals("CBOMatic: no results; exit 3 - internal error: the tool stopped before the results were complete", StdoutLine.failed(RunExit(3, emptyList())))
    }
}
