package dev.cbomatic.outputs.csv

import dev.cbomatic.api.CodeMeanings
import dev.cbomatic.api.CoverageNotes
import dev.cbomatic.outputs.sanitise.Sanitiser
import java.io.OutputStream

/**
 * The A.7 frame shared by every CSV file: row 1 disclaimer, row 2 options and evaluation date, row 3 header, data
 * rows, one empty record, then one row per footnote code F1…F7. Every cell gets the §11.2 CSV rule here, after the
 * footnote text was added (A.7). The RBI files add rows of their own: [notice] rows before row 1 and [above] rows
 * between row 2 and the header, name their own [layout] sentence and, using no footnote code, leave out [footnotes].
 */
public object CsvDocument {
    /** Assembles one file and writes it to [out]; [data] is read once, row by row. */
    public fun write(
        ctx: OutputContext,
        header: List<String>,
        data: Sequence<List<String>>,
        out: OutputStream,
        notice: List<List<String>> = emptyList(),
        above: List<List<String>> = emptyList(),
        layout: String = Disclaimer.CERT_IN_LAYOUT,
        footnotes: Boolean = true,
        below: List<List<String>> = emptyList(),
    ): Unit = CsvWriter.write(rows(ctx, header, data, notice, above, layout, footnotes, below).map { row -> row.map { Sanitiser.csvCell(it) } }, out)

    /** The rows of one file, before CSV escaping; the workbook sheets use the same frame. */
    internal fun rows(
        ctx: OutputContext,
        header: List<String>,
        data: Sequence<List<String>>,
        notice: List<List<String>> = emptyList(),
        above: List<List<String>> = emptyList(),
        layout: String = Disclaimer.CERT_IN_LAYOUT,
        footnotes: Boolean = true,
        below: List<List<String>> = emptyList(),
    ): Sequence<List<String>> = sequence {
        // A library's bank file says first that it is not the app's CBOM.
        if (ctx.words.library) {
            yield(listOf("# ${CoverageNotes.LIBRARY_SCANNED}"))
            yield(listOf("# ${CoverageNotes.LIBRARY_NOT_CHECKED}"))
            gaps(ctx).forEach { yield(listOf("# Not complete: $it")) }
        }
        yieldAll(notice)
        yield(listOf(Disclaimer.row1(ctx, layout)))
        yield(listOf(Disclaimer.row2(ctx)))
        yieldAll(above)
        yield(header)
        data.forEach { row ->
            require(row.size == header.size) { "every data row must have ${header.size} cells" }
            yield(row)
        }
        // Notes about the table stand under it, so the disclaimer and the header keep their rows.
        if (footnotes || below.isNotEmpty()) yield(emptyList())
        yieldAll(below)
        if (footnotes) {
            Footnote.entries.forEach { yield(listOf(it.row(ctx.words))) }
        }
    }

    /**
     * What a library's list lacks, in the file itself: a coverage level alone does not tell the bank that the algorithms
     * of a crypto library are not listed. Every signal that lowers the level, the calls that were dropped and the key
     * size notes, a possibly weak RSA size first.
     */
    private fun gaps(ctx: OutputContext): List<String> {
        val signals = ctx.inventory.coverage.signals.filter {
            it.affects != null || it.code == CoverageNotes.RUNTIME_CALLS_NOT_LISTED || it.code in CoverageNotes.KEY_SIZE_CODES
        }
        val shown = CoverageNotes.rsaFirst(CoverageNotes.strongest(signals, MAX_GAPS)).map { s ->
            Sanitiser.cap(ctx.words.worded(s.detail.ifBlank { CodeMeanings.labelled(s.code) }, s.entries))
        }
        val more = signals.size - MAX_GAPS
        return if (more > 0) shown + "$more more reasons; see Coverage in the vendor's report" else shown
    }

    private const val MAX_GAPS = 10

    /** The empty-group data row: the text in the first cell, other cells empty, coverage in [coverageColumn]. */
    public fun emptyRow(width: Int, text: String, coverageColumn: Int, coverage: String): List<String> =
        List(width) { i ->
            when (i) {
                0 -> text
                coverageColumn -> coverage
                else -> ""
            }
        }
}
