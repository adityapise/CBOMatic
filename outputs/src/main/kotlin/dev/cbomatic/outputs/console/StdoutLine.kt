package dev.cbomatic.outputs.console

import dev.cbomatic.api.CoverageNotes
import dev.cbomatic.api.Inventory
import dev.cbomatic.api.RunExit
import dev.cbomatic.api.Severity
import dev.cbomatic.outputs.report.ScanCounts
import dev.cbomatic.outputs.sanitise.Sanitiser

/**
 * The single stdout result line (DESIGN §8.8, A.10):
 * `CBOMatic: <n> assets, <c> critical, <h> high; coverage <LEVEL>[ (<first 2 signal details>)]; exit <code> - <meaning> -> <path>`.
 *
 * The child knows everything up to the coverage ([head]); only the CLI knows the final exit (§4.5) and the relative
 * output folder, so it adds both with [complete]. Every input-derived part goes through the terminal sanitiser; the line
 * never contains a line break.
 */
public object StdoutLine {
    private const val SHOWN_SIGNALS = 2

    /** `CBOMatic: … ; coverage …` from the Inventory (counts as in `summary.json`). */
    public fun head(inv: Inventory): String {
        val counts = ScanCounts(inv)
        val details = details(inv)
        val cov = if (details.isEmpty()) "" else " (${details.joinToString("; ")})"
        return "CBOMatic: ${counts.counted.size} assets, ${counts.bySeverity[Severity.CRITICAL] ?: 0} critical, " +
            "${counts.bySeverity[Severity.HIGH] ?: 0} high; coverage ${inv.coverage.level}$cov"
    }

    /** The complete line: [head], the final [exit] with its meaning, and [readMePath] (relative; `\` on Windows). */
    public fun complete(head: String, exit: RunExit, readMePath: String): String = Sanitiser.terminalText("$head; ${exit.line} -> $readMePath")

    /** Line used when no Inventory exists (`PARENT_FALLBACK_FAILED`, §4.4). */
    public fun failed(exit: RunExit): String = Sanitiser.terminalText("CBOMatic: no results; ${exit.line}")

    /**
     * Two details, of the strongest signals: the cross-platform sentence for a framework (A.10),
     * `protector: <name>` for a named protector, else the signal detail (or code).
     */
    public fun details(inv: Inventory): List<String> {
        val exit5 = inv.runInfo.exitCode == EXIT_COVERAGE
        val frameworks = CoverageNotes.frameworks(inv.coverage).map { f ->
            "${f.display} ${if (inv.subject.library != null) "library" else "app"}: ${f.stdout} not analysed; " + if (exit5) "low coverage is expected, see READ-ME-FIRST.txt" else "see READ-ME-FIRST.txt"
        }
        val frameworkSignals = CoverageNotes.frameworks(inv.coverage).map { it.signal }.toSet()
        val lowering = inv.coverage.signals.filter { it.affects != null && it.code !in frameworkSignals }
        val others = CoverageNotes.strongest(lowering, SHOWN_SIGNALS).map { s ->
            when {
                s.code.startsWith(CoverageNotes.PROTECTOR_NAMED) -> "protector: " + Sanitiser.terminal(s.code.removePrefix(CoverageNotes.PROTECTOR_NAMED))
                s.detail.isNotBlank() -> Sanitiser.terminal(s.detail)
                else -> Sanitiser.terminal(s.code)
            }
        }
        return (frameworks + others).distinct().take(SHOWN_SIGNALS)
    }

    private const val EXIT_COVERAGE = 5
}
