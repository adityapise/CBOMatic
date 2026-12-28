package dev.cbomatic.outputs.csv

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
    ): Unit = CsvWriter.write(rows(ctx, header, data, notice, above, layout, footnotes).map { row -> row.map { Sanitiser.csvCell(it) } }, out)

    /** The rows of one file, before CSV escaping. */
    private fun rows(
        ctx: OutputContext,
        header: List<String>,
        data: Sequence<List<String>>,
        notice: List<List<String>>,
        above: List<List<String>>,
        layout: String,
        footnotes: Boolean,
    ): Sequence<List<String>> = sequence {
        yieldAll(notice)
        yield(listOf(Disclaimer.row1(ctx, layout)))
        yield(listOf(Disclaimer.row2(ctx)))
        yieldAll(above)
        yield(header)
        data.forEach { row ->
            require(row.size == header.size) { "every data row must have ${header.size} cells" }
            yield(row)
        }
        if (footnotes) {
            yield(emptyList())
            Footnote.entries.forEach { yield(listOf(it.row)) }
        }
    }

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
