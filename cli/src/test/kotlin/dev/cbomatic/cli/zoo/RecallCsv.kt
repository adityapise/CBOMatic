package dev.cbomatic.cli.zoo

import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale

/**
 * Writes `build/reports/zoo/recall.csv` (A.11): header `artefact,case,field,expected,actual,ok`, rows sorted, UTF-8 BOM,
 * "\r\n" line ends and RFC 4180 quoting (AD1). Read by the validation report (A.18 corpusReport).
 */
internal object RecallCsv {
    const val HEADER: String = "artefact,case,field,expected,actual,ok"
    private const val BOM = "\uFEFF"

    fun render(rows: List<RecallRow>): String {
        val sorted = rows.sortedWith(compareBy<RecallRow>({ it.artefact }, { it.case }, { it.field }, { it.expected }, { it.actual }, { it.ok }))
        return buildString {
            append(BOM).append(HEADER).append("\r\n")
            sorted.forEach { r ->
                listOf(r.artefact, r.case, r.field, r.expected, r.actual, r.ok.toString()).joinTo(this, ",") { cell(it) }
                append("\r\n")
            }
        }
    }

    fun write(file: Path, rows: List<RecallRow>) {
        file.parent?.let { Files.createDirectories(it) }
        Files.writeString(file, render(rows), Charsets.UTF_8)
    }

    /**
     * Per-field recall (FIX04): rows grouped by the field after '#' (`asset`, `keySize`, `rules`, …), "field ok/total
     * percent", sorted by field, then a total line. Known misses count as not found: this is recall, not the pass verdict.
     */
    fun summary(rows: List<RecallRow>): String = buildString {
        append("per-field recall (ok/total)\n")
        rows.groupBy { it.field.substringAfterLast('#') }.toSortedMap().forEach { (field, rs) -> line(field, rs) }
        line("TOTAL", rows)
    }

    private fun StringBuilder.line(field: String, rs: List<RecallRow>) {
        val ok = rs.count { it.ok }
        val pct = if (rs.isEmpty()) 0 else ok * 1000 / rs.size
        append(String.format(Locale.ROOT, "  %-34s %5d/%-5d %3d.%d %%\n", field, ok, rs.size, pct / 10, pct % 10))
    }

    fun writeSummary(file: Path, rows: List<RecallRow>) {
        file.parent?.let { Files.createDirectories(it) }
        Files.writeString(file, summary(rows), Charsets.UTF_8)
    }

    private fun cell(s: String): String =
        if (s.any { it == ',' || it == '"' || it == '\r' || it == '\n' }) "\"" + s.replace("\"", "\"\"") + "\"" else s
}
