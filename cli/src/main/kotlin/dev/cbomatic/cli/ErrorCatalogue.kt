package dev.cbomatic.cli

import dev.cbomatic.api.CodeMeanings
import dev.cbomatic.outputs.sanitise.Sanitiser

/**
 * The §9.2 error messages. The texts come from the one table of meanings ([CodeMeanings]); the raising code passes only
 * the detail (a file name, "Supplement line 4: …", "<option>: <problem>"). Every detail goes through the terminal
 * sanitiser (§11.2), since it may contain a file name or a value from the input.
 */
public object ErrorCatalogue {
    private const val USAGE = 2
    private const val INTERNAL = 3

    public const val E000: String = "CBM-E000"
    public const val E002: String = "CBM-E002"
    public const val E006: String = "CBM-E006"
    public const val E007: String = "CBM-E007"
    public const val E010: String = "CBM-E010"
    public const val E012: String = "CBM-E012"
    public const val E014: String = "CBM-E014"
    public const val E015: String = "CBM-E015"

    /** `scan.log` or the `--bundle` zip could not be written after a finished scan. */
    public const val W011: String = "CBM-W011"

    /** Every `CBM-E` code in §9.2 order. */
    public val CODES: List<String> = CodeMeanings.codes.keys.filter { it.startsWith("CBM-E") }

    /** The [W011] line that names the [missing] file (relative output path). */
    public fun notWritten(missing: String): String = CodeMeanings.line(W011, missing)

    /** The [W011] line for a finished file whose result line could not be brought up to date. */
    public fun notRestated(path: String): String = CodeMeanings.line(W011, "$path still shows the earlier result")

    /** The exit code of [code]; unknown codes are internal errors (3). */
    public fun exit(code: String): Int = if (code == E000 || code == E010 || code !in CODES) INTERNAL else USAGE

    /** The stderr line for [code] with the raiser's [detail]; an unknown code is reported as [E000]. */
    public fun message(code: String, detail: String?): String =
        CodeMeanings.line(if (code in CODES) code else E000, detail?.let { Sanitiser.terminal(it) })
}
