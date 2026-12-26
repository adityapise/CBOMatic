package dev.cbomatic.cli

/**
 * Where the CLI writes: stdout gets only the result line and the plain outputs of `validate`, `policy`, `version`
 * and help; stderr gets logs, warnings, errors and the progress line. Only `Main` connects these to the real streams;
 * tests record them. Every line call adds `\n` itself (§8.10).
 */
public class CliConsole(
    private val writeOut: (String) -> Unit,
    private val writeErr: (String) -> Unit,
    /** True when stderr is an interactive terminal: the progress line is shown only then (§8.8, P19a open point). */
    public val stderrIsTerminal: Boolean = false,
) {
    public fun out(line: String) {
        writeOut(line + NL)
    }

    public fun err(line: String) {
        writeErr(line + NL)
    }

    /** Raw stderr text without a line end (the `\r` progress line). */
    public fun errRaw(text: String) {
        writeErr(text)
    }

    private companion object {
        const val NL = "\n"
    }
}
