package dev.cbomatic.outputs

import dev.cbomatic.outputs.csv.StrictCsv

/** The [StrictCsv] reader (test fixtures, shared with `:cli`) and the A.7 frame of the CSV writer tests. */
internal object TestCsv {
    fun text(bytes: ByteArray): String = StrictCsv.text(bytes)

    fun parse(bytes: ByteArray): List<List<String>> = StrictCsv.parse(bytes)

    /** Data rows: from row 4 up to the empty record. */
    fun data(rows: List<List<String>>): List<List<String>> = rows.drop(3).takeWhile { it.isNotEmpty() }
}
