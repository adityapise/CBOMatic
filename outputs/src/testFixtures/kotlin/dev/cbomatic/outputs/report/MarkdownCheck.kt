package dev.cbomatic.outputs.report

import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * The strict Markdown check of §11.2 / §10 item 7 for `report.md`. It follows CommonMark/GFM: table rows are split on
 * pipes behind an even number of backslashes before inline parsing; code spans close on a backtick run of the same
 * length.
 */
object MarkdownCheck {
    /** The fixed A.10 headings below the title. */
    val FIXED_HEADINGS: Set<String> = setOf(
        "## Header", "## Summary", "### Counts by status, quantum status and severity", "### Fix before release", "### Plan (dated)",
        "### Depends on Android/Play or a library owner", "### Information", "### Top 5 actions", "### Dated deadlines", "## Assets",
        "## Library capabilities (not evidence of use)", "## Protector findings", "## Coverage", "## Method and limits", "## Disclaimer",
    )
    private val ASSET_HEADING = Regex("^### (Algorithms|Keys|Protocols|Certificates): `.*")

    /** One title, every fixed heading exactly once, and asset headings; returns the number of asset headings. */
    fun headings(text: String): Int {
        assertFalse(text.contains('\r'), "LF line ends only")
        val headings = text.split('\n').filter { it.trimStart().startsWith("#") }
        assertTrue(headings[0].startsWith("# CBOMatic report: `"), headings[0])
        val (fixed, other) = headings.drop(1).partition { it in FIXED_HEADINGS }
        other.forEach { h -> assertTrue(h.matches(ASSET_HEADING), "unexpected heading: $h") }
        assertEquals(FIXED_HEADINGS.sorted(), fixed.sorted(), "every fixed heading exactly once")
        return other.size
    }

    /** No link, image, raw HTML or URL outside code spans, no text of [domains] there, and every code span is closed. */
    fun prose(text: String, domains: List<String>) {
        text.split('\n').forEachIndexed { i, line ->
            val prose = proseOf(line, i)
            assertFalse(Regex("(?<!\\\\)\\]\\s*\\(").containsMatchIn(prose), "link/image target on line ${i + 1}: $line")
            assertFalse(Regex("(?<!\\\\)!(?<!\\\\)\\[").containsMatchIn(prose), "image on line ${i + 1}: $line")
            assertFalse(Regex("(?<!\\\\)<").containsMatchIn(prose), "raw HTML on line ${i + 1}: $line")
            assertFalse(Regex("(?i)https?://").containsMatchIn(prose), "live URL on line ${i + 1}: $line")
            domains.forEach { assertFalse(prose.contains(it, ignoreCase = true), "live domain $it on line ${i + 1}: $line") }
        }
    }

    /** Every row of a table has the cell count of its header; returns the number of tables. */
    fun tables(text: String): Int {
        val lines = text.split('\n')
        var i = 0
        var tables = 0
        while (i < lines.size) {
            if (!lines[i].startsWith("|")) {
                i++
                continue
            }
            val start = i
            val pipes = splittingPipes(lines[i])
            tables++
            while (i < lines.size && lines[i].startsWith("|")) {
                assertEquals(pipes, splittingPipes(lines[i]), "table row ${i + 1} (table from line ${start + 1}): ${lines[i]}")
                i++
            }
        }
        return tables
    }

    /** Pipes that split a GFM table row: not behind an odd number of backslashes (code spans do not protect them). */
    private fun splittingPipes(line: String): Int {
        var n = 0
        var slashes = 0
        for (c in line) {
            if (c == '|' && slashes % 2 == 0) n++
            slashes = if (c == '\\') slashes + 1 else 0
        }
        return n
    }

    /**
     * The line with every code span replaced by `CODE` (CommonMark: a backtick run not escaped by a backslash opens a
     * span that closes at the next run of the same length). Fails on an unclosed run.
     */
    private fun proseOf(line: String, index: Int): String {
        val sb = StringBuilder()
        var i = 0
        while (i < line.length) {
            val c = line[i]
            if (c == '\\' && i + 1 < line.length) {
                sb.append(c).append(line[i + 1])
                i += 2
                continue
            }
            if (c != '`') {
                sb.append(c)
                i++
                continue
            }
            var n = 0
            while (i + n < line.length && line[i + n] == '`') n++
            val close = closingRun(line, i + n, n)
            assertTrue(close >= 0, "unclosed code span on line ${index + 1}: $line")
            sb.append("CODE")
            i = close + n
        }
        return sb.toString()
    }

    private fun closingRun(line: String, from: Int, n: Int): Int {
        var j = from
        while (j < line.length) {
            if (line[j] != '`') {
                j++
                continue
            }
            var m = 0
            while (j + m < line.length && line[j + m] == '`') m++
            if (m == n) return j
            j += m
        }
        return -1
    }
}
