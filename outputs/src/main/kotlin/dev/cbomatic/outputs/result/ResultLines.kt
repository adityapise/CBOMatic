package dev.cbomatic.outputs.result

import dev.cbomatic.api.RunExit
import dev.cbomatic.outputs.html.HtmlMarkup
import dev.cbomatic.outputs.html.ReportHtml
import dev.cbomatic.outputs.html.SubmissionHtml
import dev.cbomatic.outputs.readme.ReadMeFirst
import dev.cbomatic.outputs.report.MarkdownMarkup
import dev.cbomatic.outputs.report.ReportMarkdown
import dev.cbomatic.outputs.report.ReportMarkup
import dev.cbomatic.outputs.sanitise.Sanitiser
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream

/**
 * The one line per text output that states the exit code (§4.5). The writers build it here, and [restate] replaces it in
 * a finished file when the final exit differs from the one known when the file was written (`scan.log` or the bundle zip
 * could not be written). Only CBOMatic's own fixed text can start a line with one of the prefixes: input-derived values
 * are indented, inside a table cell or have `<` escaped.
 */
public object ResultLines {
    private const val README_PREFIX = "RESULT: "
    private const val MARKDOWN_PREFIX = "| Exit | "
    private const val HTML_PREFIX = "<tr><td>Exit</td><td>"
    internal const val RESULT_CLASS: String = "result"
    private const val SUBMISSION_PREFIX = "<p class=\"$RESULT_CLASS\">"
    private const val LF = '\n'.code

    /** The files with a result line; `summary.json` is changed by `SummaryJson.withMissingOutputs`. */
    public val PATHS: List<String> = listOf(ReadMeFirst.PATH, ReportMarkdown.PATH, ReportHtml.PATH, SubmissionHtml.PATH)

    /** The result line of `READ-ME-FIRST.txt`. */
    public fun readMe(exit: RunExit): String = README_PREFIX + Sanitiser.terminalText(exit.text)

    /** The value of the report's `Exit` row: code, meaning, what to do, then the reason codes. */
    internal fun reportCell(exit: RunExit, m: ReportMarkup): String {
        val text = exit.meaning.text
        // A missing file's name comes from the app id, so that text is an input-derived value.
        val shown = if (exit.missing.isEmpty()) m.own(text) else m.cell(text)
        return "${exit.code} - $shown" + exit.reasons.joinToString("") { " " + m.cell(it) }
    }

    /** The inline HTML of the result paragraph (class [RESULT_CLASS]) of `submission.html`. */
    internal fun submission(exit: RunExit): String = "Scan result: " + Sanitiser.htmlComposed(exit.text)

    /**
     * Copies the finished file [path] (one of [PATHS]) from [input] to [output] with its result line restated for
     * [exit]; every other byte stays. False when the file has no result line.
     */
    public fun restate(path: String, input: InputStream, output: OutputStream, exit: RunExit): Boolean {
        val (prefix, line) = when (path) {
            ReadMeFirst.PATH -> README_PREFIX to readMe(exit)
            ReportMarkdown.PATH -> MARKDOWN_PREFIX to "$MARKDOWN_PREFIX${reportCell(exit, MarkdownMarkup(StringBuilder()))} |"
            ReportHtml.PATH -> HTML_PREFIX to "$HTML_PREFIX${reportCell(exit, HtmlMarkup(StringBuilder()))}</td></tr>"
            SubmissionHtml.PATH -> SUBMISSION_PREFIX to "$SUBMISSION_PREFIX${submission(exit)}</p>"
            else -> throw IllegalArgumentException("no result line in $path")
        }
        val start = prefix.toByteArray(Charsets.UTF_8)
        val from = input.buffered()
        while (true) {
            val current = readLine(from)
            if (current.isEmpty()) return false
            if (current.size >= start.size && start.indices.all { current[it] == start[it] }) {
                output.write("$line\n".toByteArray(Charsets.UTF_8))
                from.transferTo(output)
                return true
            }
            output.write(current)
        }
    }

    /** The next line with its LF; empty at the end of the stream. */
    private fun readLine(from: InputStream): ByteArray {
        val line = ByteArrayOutputStream()
        while (true) {
            val b = from.read()
            if (b >= 0) line.write(b)
            if (b < 0 || b == LF) return line.toByteArray()
        }
    }
}
