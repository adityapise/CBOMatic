package dev.cbomatic.outputs.xlsx

import dev.cbomatic.outputs.appendixt.AppendixTCsv
import dev.cbomatic.outputs.csv.CsvDocument
import dev.cbomatic.outputs.csv.Disclaimer
import dev.cbomatic.outputs.report.RsaText
import dev.cbomatic.outputs.csv.OutputContext
import dev.cbomatic.outputs.csv.ProductCsv
import dev.cbomatic.outputs.csv.Table9Csv
import dev.cbomatic.outputs.csv.Table9Group
import dev.cbomatic.outputs.csv.Table9Rows
import java.io.OutputStream

/**
 * `--format xlsx` (DESIGN Appendix D): one workbook with the content of the CSV files of submission/ and the PSB
 * component form. Every sheet is the CSV frame of A.7: disclaimer, options, header, rows, footnotes.
 */
internal object XlsxWorkbook {
    const val PATH: String = "submission/cbom.xlsx"

    fun write(ctx: OutputContext, rows: Table9Rows, out: OutputStream) {
        val appendixT = XlsxSheet("Appendix-T") {
            CsvDocument.rows(ctx, AppendixTCsv.header(ctx), AppendixTCsv.data(ctx, rows), AppendixTCsv.notice(ctx), below = rows.bundledNotice() + RsaText.notices(ctx))
        }
        val groups = Table9Group.entries.map { g -> XlsxSheet(g.layoutName) { CsvDocument.rows(ctx, rows.header(g), Table9Csv.data(g, rows), below = rows.bundledNotice(rows.bundled(g) > 0) + if (g == Table9Group.ALGORITHMS) RsaText.notices(ctx) else emptyList()) } }
        val product = XlsxSheet("Product") {
            val (header, data) = ProductCsv.table(ctx, rows)
            CsvDocument.rows(ctx, header, data.asSequence())
        }
        // Built once: the sheet is written twice, and its rows gather every asset.
        val components by lazy { PsbForm.data(ctx, rows) }
        val psb = XlsxSheet(ctx.layout.psbDeclaration.sheet) {
            CsvDocument.rows(ctx, PsbForm.header(ctx), components.asSequence(), notice = PsbForm.notice(ctx), layout = Disclaimer.PSB_LAYOUT)
        }
        XlsxPackage.write(out, listOf(appendixT) + groups + product + psb)
    }
}
