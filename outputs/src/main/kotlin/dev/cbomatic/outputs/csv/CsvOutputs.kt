package dev.cbomatic.outputs.csv

import dev.cbomatic.outputs.Utf8Out
import dev.cbomatic.outputs.appendixt.AppendixTCsv
import dev.cbomatic.outputs.findings.FindingsCsv
import dev.cbomatic.outputs.rbi.RbiCsv
import java.io.OutputStream
import java.util.SortedMap

/**
 * All v0.1 CSV files of one scan (§8.1, §8.6), keyed by their path relative to the output folder (`/` separated). Each
 * value writes its file to a stream when called.
 */
public object CsvOutputs {
    public const val SUBMISSION: String = "submission"
    public const val INTERNAL: String = "internal"

    /** `--format csv`: the product and the four Table 9 files. */
    public fun table9(ctx: OutputContext, rows: Table9Rows = Table9Rows(ctx)): SortedMap<String, (OutputStream) -> Unit> {
        val out = sortedMapOf<String, (OutputStream) -> Unit>()
        out["$SUBMISSION/${ProductCsv.FILE_NAME}"] = { ProductCsv.write(ctx, rows, it) }
        Table9Group.entries.forEach { g -> out["$SUBMISSION/${rows.fileName(g)}"] = { Table9Csv.write(ctx, g, rows, it) } }
        return out
    }

    /** `--format appendix-t`. */
    public fun appendixT(ctx: OutputContext, rows: Table9Rows = Table9Rows(ctx)): SortedMap<String, (OutputStream) -> Unit> =
        sortedMapOf("$SUBMISSION/${AppendixTCsv.FILE_NAME}" to { out: OutputStream -> AppendixTCsv.write(ctx, rows, out) })

    /** `--format findings`. */
    public fun findings(ctx: OutputContext, rows: Table9Rows = Table9Rows(ctx)): SortedMap<String, (OutputStream) -> Unit> =
        sortedMapOf("$INTERNAL/${FindingsCsv.FILE_NAME}" to { out: OutputStream -> FindingsCsv.write(ctx, rows, out) })

    /** `--format rbi` (opt-in, not part of `all`): the Annex III and Annex V drafts. */
    public fun rbi(ctx: OutputContext, cbomSerial: String?, rows: Table9Rows = Table9Rows(ctx)): SortedMap<String, (OutputStream) -> Unit> =
        sortedMapOf(
            "$INTERNAL/${RbiCsv.ANNEX_III}" to { out: OutputStream -> RbiCsv.writeAnnexIII(ctx, rows, cbomSerial, out) },
            "$INTERNAL/${RbiCsv.ANNEX_V}" to { out: OutputStream -> RbiCsv.writeAnnexV(ctx, rows, out) },
        )

    /** The bytes of every CSV file of `all`. */
    public fun all(ctx: OutputContext): SortedMap<String, ByteArray> {
        val rows = Table9Rows(ctx)
        return (table9(ctx, rows) + appendixT(ctx, rows) + findings(ctx, rows)).mapValues { Utf8Out.bytes(it.value) }.toSortedMap()
    }
}
