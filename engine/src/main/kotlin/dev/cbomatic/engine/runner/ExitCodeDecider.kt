package dev.cbomatic.engine.runner

import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.Severity
import dev.cbomatic.api.StatusPolicy
import kotlinx.serialization.Serializable

/** `--fail-on-coverage` (§4.5): the gate fires when coverage is **at or worse than** this level. */
@Serializable
public enum class FailOnCoverage(public val option: String) {
    NONE("none"),
    REDUCED("reduced"),
    MINIMAL("minimal"),
    ;

    public companion object {
        public val DEFAULT: FailOnCoverage = MINIMAL

        public fun parse(text: String): FailOnCoverage =
            entries.firstOrNull { it.option == text } ?: throw UsageException("CBM-E012", "--fail-on-coverage must be none, reduced or minimal")
    }
}

/** `--fail-on`: null = `none`. */
public object FailOn {
    public fun parse(text: String): Severity? =
        if (text == "none") {
            null
        } else {
            Severity.entries.firstOrNull { it.name.lowercase() == text }
                ?: throw UsageException("CBM-E012", "--fail-on must be none, info, low, medium, high or critical")
        }
}

/** Everything the exit decision depends on (A.6). */
public data class ExitInput(
    val scanComplete: Boolean,
    val diagnostics: List<AnalyzerDiagnostic>,
    val coverage: CoverageLevel,
    val failOnCoverage: FailOnCoverage,
    /** null = `--fail-on none`. */
    val failOn: Severity?,
    /** Severities of all asset rule hits and component notes. */
    val hitSeverities: List<Severity>,
    val allowPartial: Boolean,
    val usageOrInputError: Boolean = false,
    val parentInternalError: Boolean = false,
    val parentFallbackFailed: Boolean = false,
)

/** The exit code and every applicable reason. */
public data class ExitDecision(val code: Int, val reasons: List<String>)

/** A.6 exit computation; precedence 3 > 2 > 4 > 5 > 1 > 0 (§4.5). */
public object ExitCodeDecider {
    public const val OK: Int = 0
    public const val FAIL_ON: Int = 1
    public const val USAGE: Int = 2
    public const val INTERNAL: Int = 3
    public const val PARTIAL: Int = 4
    public const val COVERAGE: Int = 5

    public fun decide(i: ExitInput): ExitDecision {
        if (i.parentFallbackFailed) return ExitDecision(INTERNAL, listOf(ExitPolicy.REASON_PARENT_FALLBACK_FAILED))
        if (i.parentInternalError) return ExitDecision(INTERNAL, emptyList())
        if (i.usageOrInputError) return ExitDecision(USAGE, emptyList())
        val reasons = mutableListOf<String>()
        val partial = ExitPolicy.isPartial(i.scanComplete, i.diagnostics)
        if (partial) reasons += ExitPolicy.REASON_PARTIAL
        val failCov = when (i.failOnCoverage) {
            FailOnCoverage.NONE -> false
            FailOnCoverage.MINIMAL -> i.coverage == CoverageLevel.MINIMAL
            FailOnCoverage.REDUCED -> i.coverage == CoverageLevel.REDUCED || i.coverage == CoverageLevel.MINIMAL
        }
        if (failCov) reasons += "COVERAGE_${i.coverage.name}"
        val order = StatusPolicy.severityOrder
        val hits = i.failOn?.let { gate -> i.hitSeverities.filter { order.indexOf(it) <= order.indexOf(gate) } } ?: emptyList()
        if (hits.isNotEmpty()) reasons += "FAIL_ON_${hits.minBy { order.indexOf(it) }.name}"
        val code = when {
            partial && !i.allowPartial -> PARTIAL
            failCov -> COVERAGE
            hits.isNotEmpty() -> FAIL_ON
            else -> OK
        }
        return ExitDecision(code, reasons)
    }
}
