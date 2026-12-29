package dev.cbomatic.outputs.csv

import dev.cbomatic.outputs.report.RsaText
import dev.cbomatic.outputs.Utf8Out
import java.io.OutputStream

/** The four `certin-<group>.csv` files (§8.6, A.7): Table 9 columns verbatim, then the `[CBOMatic]` columns. */
public object Table9Csv {
    /** Header and data rows of [group] before CSV escaping; an empty group gets the A.7 empty-group row. */
    public fun table(ctx: OutputContext, group: Table9Group, rows: Table9Rows = Table9Rows(ctx)): Pair<List<String>, List<List<String>>> =
        rows.header(group) to data(group, rows).toList()

    /** The data rows of [table], built one at a time. */
    internal fun data(group: Table9Group, rows: Table9Rows): Sequence<List<String>> {
        if (rows.count(group) > 0) return rows.sequence(group).map { it.table9 + it.cbomatic + it.full + it.foundIn }
        val header = rows.header(group)
        return sequenceOf(CsvDocument.emptyRow(header.size, rows.emptyText(group), header.indexOf(CsvLayout.COVERAGE), rows.coverage))
    }

    /** Writes the file of [group] to [out]. */
    public fun write(ctx: OutputContext, group: Table9Group, rows: Table9Rows, out: OutputStream): Unit =
        CsvDocument.write(ctx, rows.header(group), data(group, rows), out, below = rows.bundledNotice(rows.bundled(group) > 0) + if (group == Table9Group.ALGORITHMS) RsaText.notices(ctx) else emptyList())

    /** The encoded file of [group]. */
    public fun write(ctx: OutputContext, group: Table9Group, rows: Table9Rows = Table9Rows(ctx)): ByteArray =
        Utf8Out.bytes { write(ctx, group, rows, it) }
}
