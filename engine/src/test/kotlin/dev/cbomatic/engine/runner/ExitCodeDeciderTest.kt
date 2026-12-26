package dev.cbomatic.engine.runner

import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.Severity
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import kotlin.test.Test
import kotlin.test.assertEquals

class ExitCodeDeciderTest {
    private fun diag(status: DiagnosticStatus) = AnalyzerDiagnostic("dex", "X", status, emptyList())

    private fun input(
        partial: Boolean = false,
        coverage: CoverageLevel = CoverageLevel.FULL,
        gate: FailOnCoverage = FailOnCoverage.MINIMAL,
        failOn: Severity? = null,
        hits: List<Severity> = emptyList(),
        allowPartial: Boolean = false,
    ) = ExitInput(true, if (partial) listOf(diag(DiagnosticStatus.FAILED)) else emptyList(), coverage, gate, failOn, hits, allowPartial)

    /** Literal rows: partial, coverage, gate, failOn, hits, allowPartial -> code, reasons. */
    @ParameterizedTest(name = "{index}: {0} {1} {2} {3} {4} {5} -> {6} {7}")
    @CsvSource(
        delimiter = '|',
        value = [
            "false|FULL   |minimal|none    |        |false|0|",
            "true |FULL   |minimal|none    |        |false|4|PARTIAL",
            "true |FULL   |minimal|none    |        |true |0|PARTIAL",
            "false|MINIMAL|minimal|none    |        |false|5|COVERAGE_MINIMAL",
            "false|REDUCED|minimal|none    |        |false|0|",
            "false|REDUCED|reduced|none    |        |false|5|COVERAGE_REDUCED",
            "false|MINIMAL|none   |none    |        |false|0|",
            "false|FULL   |minimal|high    |LOW     |false|0|",
            "false|FULL   |minimal|high    |HIGH    |false|1|FAIL_ON_HIGH",
            "false|FULL   |minimal|medium  |LOW,HIGH,MEDIUM|false|1|FAIL_ON_HIGH",
            "false|FULL   |minimal|info    |INFO    |false|1|FAIL_ON_INFO",
            "false|FULL   |minimal|none    |CRITICAL|false|0|",
            "true |MINIMAL|minimal|low     |CRITICAL|false|4|PARTIAL,COVERAGE_MINIMAL,FAIL_ON_CRITICAL",
            "true |MINIMAL|minimal|low     |CRITICAL|true |5|PARTIAL,COVERAGE_MINIMAL,FAIL_ON_CRITICAL",
            "true |REDUCED|minimal|low     |CRITICAL|true |1|PARTIAL,FAIL_ON_CRITICAL",
            "false|MINIMAL|reduced|critical|HIGH    |false|5|COVERAGE_MINIMAL",
        ],
    )
    fun `literal rows`(partial: Boolean, cov: String, gate: String, failOn: String, hits: String?, allow: Boolean, code: Int, reasons: String?) {
        val d = ExitCodeDecider.decide(
            input(partial, CoverageLevel.valueOf(cov.trim()), FailOnCoverage.parse(gate.trim()), FailOn.parse(failOn.trim()),
                hits?.split(',')?.map { Severity.valueOf(it.trim()) } ?: emptyList(), allow),
        )
        assertEquals(code, d.code)
        assertEquals(reasons?.split(',') ?: emptyList(), d.reasons)
    }

    /** Every combination: each reason is listed when it applies, and the code follows 4 > 5 > 1 > 0. */
    @Test
    fun `every combination of reasons and allow-partial`() {
        val hitSets = listOf(emptyList(), listOf(Severity.INFO), listOf(Severity.MEDIUM, Severity.CRITICAL))
        val gates = listOf(null) + Severity.entries
        var n = 0
        for (partial in listOf(false, true)) for (cov in CoverageLevel.entries) for (gate in FailOnCoverage.entries)
            for (failOn in gates) for (hits in hitSets) for (allow in listOf(false, true)) {
                val d = ExitCodeDecider.decide(input(partial, cov, gate, failOn, hits, allow))
                val covHit = when (gate) {
                    FailOnCoverage.NONE -> false
                    FailOnCoverage.MINIMAL -> cov == CoverageLevel.MINIMAL
                    FailOnCoverage.REDUCED -> cov != CoverageLevel.FULL
                }
                val failing = if (failOn == null) emptyList() else hits.filter { it.ordinal <= failOn.ordinal }
                val expectedReasons = buildList {
                    if (partial) add("PARTIAL")
                    if (covHit) add("COVERAGE_${cov.name}")
                    failing.minByOrNull { it.ordinal }?.let { add("FAIL_ON_${it.name}") }
                }
                val expectedCode = when {
                    partial && !allow -> 4
                    covHit -> 5
                    failing.isNotEmpty() -> 1
                    else -> 0
                }
                assertEquals(expectedReasons, d.reasons, "partial=$partial cov=$cov gate=$gate failOn=$failOn hits=$hits allow=$allow")
                assertEquals(expectedCode, d.code, "partial=$partial cov=$cov gate=$gate failOn=$failOn hits=$hits allow=$allow")
                n++
            }
        assertEquals(2 * 3 * 3 * 6 * 3 * 2, n)
    }

    @Test
    fun `fail-on-coverage none never yields 5`() {
        for (cov in CoverageLevel.entries) assertEquals(0, ExitCodeDecider.decide(input(coverage = cov, gate = FailOnCoverage.NONE)).code)
        assertEquals(5, ExitCodeDecider.decide(input(coverage = CoverageLevel.MINIMAL)).code)
        assertEquals(0, ExitCodeDecider.decide(input(coverage = CoverageLevel.REDUCED)).code)
        assertEquals(5, ExitCodeDecider.decide(input(coverage = CoverageLevel.REDUCED, gate = FailOnCoverage.REDUCED)).code)
        assertEquals(FailOnCoverage.MINIMAL, FailOnCoverage.DEFAULT)
    }

    @Test
    fun `SKIPPED diagnostics never make a scan partial`() {
        val d = ExitCodeDecider.decide(
            ExitInput(true, listOf(diag(DiagnosticStatus.SKIPPED)), CoverageLevel.FULL, FailOnCoverage.MINIMAL, null, emptyList(), false),
        )
        assertEquals(ExitDecision(0, emptyList()), d)
        for (s in DiagnosticStatus.entries - DiagnosticStatus.SKIPPED) {
            val p = ExitCodeDecider.decide(ExitInput(true, listOf(diag(s)), CoverageLevel.FULL, FailOnCoverage.MINIMAL, null, emptyList(), false))
            assertEquals(4, p.code, s.name)
        }
        val incomplete = ExitCodeDecider.decide(ExitInput(false, emptyList(), CoverageLevel.FULL, FailOnCoverage.MINIMAL, null, emptyList(), false))
        assertEquals(4, incomplete.code)
    }

    @Test
    fun `3 beats 2 beats everything else`() {
        val worst = input(partial = true, coverage = CoverageLevel.MINIMAL, failOn = Severity.INFO, hits = listOf(Severity.HIGH))
        assertEquals(ExitDecision(3, listOf("PARENT_FALLBACK_FAILED")), ExitCodeDecider.decide(worst.copy(parentFallbackFailed = true, usageOrInputError = true)))
        assertEquals(3, ExitCodeDecider.decide(worst.copy(parentInternalError = true, usageOrInputError = true)).code)
        assertEquals(2, ExitCodeDecider.decide(worst.copy(usageOrInputError = true)).code)
    }

    @Test
    fun `option parsing`() {
        assertEquals(null, FailOn.parse("none"))
        assertEquals(Severity.CRITICAL, FailOn.parse("critical"))
        val e = runCatching { FailOn.parse("severe") }.exceptionOrNull() as UsageException
        assertEquals("CBM-E012", e.code)
        assertEquals("CBM-E012", (runCatching { FailOnCoverage.parse("full") }.exceptionOrNull() as UsageException).code)
    }
}
