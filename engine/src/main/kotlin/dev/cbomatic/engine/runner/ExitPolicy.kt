package dev.cbomatic.engine.runner

import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.CodeMeanings
import dev.cbomatic.api.Coverage
import dev.cbomatic.api.CoverageThresholds
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.engine.coverage.CoverageCalculator
import dev.cbomatic.engine.coverage.CoverageInput

/** Shared runner constants; the exit decision itself is [ExitCodeDecider] (A.6). */
public object ExitPolicy {
    public const val OK: Int = 0
    public const val INTERNAL: Int = 3
    public const val PARTIAL: Int = 4
    public const val REASON_PARTIAL: String = "PARTIAL"
    public const val REASON_PARENT_FALLBACK_FAILED: String = "PARENT_FALLBACK_FAILED"

    /** Warning printed whenever the child did not finish (§4.4). */
    public val PARTIAL_WARNING: String = partial("the scan stopped early; the results come from the parts that finished")
    public const val OOM_HINT: String = "try --jobs 1 or set CBOMATIC_HEAP=3g"

    private val partialStatuses = setOf(
        DiagnosticStatus.FAILED, DiagnosticStatus.BUDGET_EXCEEDED, DiagnosticStatus.TIMED_OUT, DiagnosticStatus.OOM, DiagnosticStatus.CRASHED,
    )

    /** A.6: partial if the scan did not complete or any diagnostic other than SKIPPED. */
    public fun isPartial(scanComplete: Boolean, diagnostics: List<AnalyzerDiagnostic>): Boolean =
        !scanComplete || diagnostics.any { it.status in partialStatuses }

    /** A `CBM-W010` line that says [why] the scan is partial. */
    public fun partial(why: String): String = CodeMeanings.line("CBM-W010", why)

    /** `CBM-W010` of a partial scan whose child finished (§9.2). */
    public fun partialWarning(diagnostics: List<AnalyzerDiagnostic>): String {
        val n = diagnostics.count { it.status in partialStatuses }
        return partial("$n ${if (n == 1) "part" else "parts"} of the app could not be scanned")
    }

    /** The coverage of a run from everything [results] collected (§5.7, A.15). */
    public fun coverage(results: ResultCollector, thresholds: CoverageThresholds, scanAborted: Boolean, anomalousInput: Boolean): Coverage =
        CoverageCalculator.compute(
            CoverageInput(results.coverageEvidence, results.signals, results.diagnostics, results.findingsDropped, scanAborted, anomalousInput),
            thresholds,
        )
}
