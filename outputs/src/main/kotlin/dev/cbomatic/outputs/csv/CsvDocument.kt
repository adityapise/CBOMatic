package dev.cbomatic.outputs.csv

import dev.cbomatic.outputs.sanitise.Sanitiser
import java.io.OutputStream

/**
 * The A.7 frame shared by every CSV file: row 1 disclaimer, row 2 options and evaluation date, row 3 header, data
 * rows, one empty record, then one row per footnote code F1…F7. Every cell gets the §11.2 CSV rule here, after the
 * footnote text was added (A.7).
 */
public object CsvDocument {
    /** Assembles one file and writes it to [out]; [data] is read once, row by row. */
    public fun write(ctx: OutputContext, header: List<String>, data: Sequence<List<String>>, out: OutputStream): Unit =
        CsvWriter.write(rows(ctx, header, data).map { row -> row.map { Sanitiser.csvCell(it) } }, out)

    /** The rows of one file, before CSV escaping. */
    private fun rows(ctx: OutputContext, header: List<String>, data: Sequence<List<String>>): Sequence<List<String>> = sequence {
        yield(listOf(Disclaimer.row1(ctx)))
        yield(listOf(Disclaimer.row2(ctx)))
        yield(header)
        data.forEach { row ->
            require(row.size == header.size) { "every data row must have ${header.size} cells" }
            yield(row)
        }
        yield(emptyList())
        Footnote.entries.forEach { yield(listOf(it.row)) }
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
