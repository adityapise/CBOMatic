package dev.cbomatic.outputs

import dev.cbomatic.api.Inventory
import dev.cbomatic.api.OutputRequest
import dev.cbomatic.api.OutputSuite
import dev.cbomatic.api.ProductOptionKeys
import dev.cbomatic.outputs.csv.AppendixTMode
import dev.cbomatic.outputs.csv.ProductDeclarations
import dev.cbomatic.outputs.csv.SubmissionColumns
import dev.cbomatic.outputs.appendixt.AppendixTCsv
import dev.cbomatic.outputs.console.StdoutLine
import dev.cbomatic.outputs.csv.CsvLayout
import dev.cbomatic.outputs.csv.CsvOutputs
import dev.cbomatic.outputs.csv.OutputContext
import dev.cbomatic.outputs.csv.ProductCsv
import dev.cbomatic.outputs.csv.Table9Group
import dev.cbomatic.outputs.csv.Table9Rows
import dev.cbomatic.outputs.findings.FindingsCsv
import dev.cbomatic.outputs.rbi.RbiCsv
import dev.cbomatic.outputs.cyclonedx.CdxSerial
import dev.cbomatic.outputs.cyclonedx.CycloneDxWriter
import dev.cbomatic.outputs.html.ReportHtml
import dev.cbomatic.outputs.html.SubmissionHtml
import dev.cbomatic.outputs.readme.ReadMeFirst
import dev.cbomatic.outputs.report.ReportMarkdown
import dev.cbomatic.outputs.summary.SummaryJson
import dev.cbomatic.outputs.xlsx.XlsxWorkbook
import java.io.OutputStream
import java.util.UUID

/**
 * The built-in writers of v0.1 (DESIGN §8.1), registered for `ServiceLoader`. Order: CSV files, CBOM, report,
 * `submission.html`, `report.md`, `report.html`, `summary.json` (so its durations include the other writers),
 * `READ-ME-FIRST.txt` last.
 */
public class DefaultOutputSuite : OutputSuite {
    override val ownedFiles: List<String> by lazy { (ALL_PATHS + ReadMeFirst.PATH).sorted() }

    override fun write(inv: Inventory, request: OutputRequest, sink: (String, (OutputStream) -> Unit) -> Unit) {
        val ctx = context(inv, request)
        val formats = request.formats ?: FORMATS
        val written = mutableListOf<String>()
        fun emit(path: String, content: (OutputStream) -> Unit) {
            sink(path, content)
            written += path
        }
        val rows = Table9Rows(ctx)
        if (CSV in formats) CsvOutputs.table9(ctx, rows).forEach { (path, content) -> emit(path, content) }
        if (APPENDIX_T in formats) CsvOutputs.appendixT(ctx, rows).forEach { (path, content) -> emit(path, content) }
        if (FINDINGS in formats) CsvOutputs.findings(ctx, rows).forEach { (path, content) -> emit(path, content) }
        // One UUID per run, so that the RBI reference is the serial number of the CBOM.
        val uuid = UUID.randomUUID()
        if (RBI in formats) {
            val serial = if (ctx.reproducible) CdxSerial.reproducible(inv) else CdxSerial.random { uuid }
            CsvOutputs.rbi(ctx, serial.takeIf { CDX in formats }, rows).forEach { (path, content) -> emit(path, content) }
        }
        if (XLSX in formats) emit(XlsxWorkbook.PATH) { XlsxWorkbook.write(ctx, rows, it) }
        if (CDX in formats) emit(CycloneDxWriter.PATH) { out -> CycloneDxWriter.write(ctx, out) { uuid } }
        if (SUBMISSION_HTML in formats) emit(SubmissionHtml.PATH) { SubmissionHtml.write(ctx, rows, it) }
        if (REPORT_MD in formats) emit(ReportMarkdown.PATH) { ReportMarkdown.write(ctx, it) }
        if (REPORT_HTML in formats) emit(ReportHtml.PATH) { ReportHtml.write(ctx, it) }
        if (SUMMARY in formats) {
            val outputs = (written + SummaryJson.PATH + ReadMeFirst.PATH).sorted()
            val durations = if (request.reproducible) null else request.durationsMs?.invoke()
            emit(SummaryJson.PATH) { it.write(SummaryJson.write(ctx, outputs, durations)) }
        }
        sink(ReadMeFirst.PATH) { ReadMeFirst.write(ctx, written + ReadMeFirst.PATH, it) }
    }

    override fun resultLine(inv: Inventory): String = StdoutLine.head(inv)

    public companion object {
        public const val CDX: String = "cdx"
        public const val CSV: String = "csv"
        public const val APPENDIX_T: String = "appendix-t"
        public const val FINDINGS: String = "findings"
        public const val SUBMISSION_HTML: String = "submission-html"
        public const val REPORT_MD: String = "report-md"

        /** `internal/report.html`: cut item 7 (§3.5); removing it touches only this token and [ReportHtml]. */
        public const val REPORT_HTML: String = "report-html"
        public const val SUMMARY: String = "summary"

        /** RBI committee report layout (Annex III and V drafts). */
        public const val RBI: String = "rbi"

        /** `submission/cbom.xlsx`: the CSV tables and the PSB form in one workbook. */
        public const val XLSX: String = "xlsx"
        private const val FULL = "full"
        private const val PER_ASSET = "per-asset"

        /** The `--format` tokens of `all` (A.6). */
        public val FORMATS: Set<String> = setOf(CDX, CSV, APPENDIX_T, FINDINGS, SUBMISSION_HTML, REPORT_MD, REPORT_HTML, SUMMARY)

        /** Tokens that must be named: `all` does not select them. */
        public val OPT_IN: Set<String> = setOf(RBI, XLSX)

        /** Every file path any format can produce (CSV names come from the layout file). */
        private val ALL_PATHS: List<String> by lazy {
            val sub = CsvOutputs.SUBMISSION
            Table9Group.entries.map { "$sub/${CsvLayout.DEFAULT.group(it.layoutName).file}" } +
                "$sub/${ProductCsv.FILE_NAME}" + "$sub/${AppendixTCsv.FILE_NAME}" + "${CsvOutputs.INTERNAL}/${FindingsCsv.FILE_NAME}" +
                "${CsvOutputs.INTERNAL}/${RbiCsv.ANNEX_III}" + "${CsvOutputs.INTERNAL}/${RbiCsv.ANNEX_V}" +
                XlsxWorkbook.PATH + CycloneDxWriter.PATH + SubmissionHtml.PATH + ReportMarkdown.PATH + ReportHtml.PATH + SummaryJson.PATH
        }

        /** Product declarations, `--submission-columns` and `--appendix-t` from the run's effective options (P20). */
        public fun declarations(options: Map<String, String>): ProductDeclarations = ProductDeclarations(
            name = options[ProductOptionKeys.PRODUCT_NAME],
            version = options[ProductOptionKeys.PRODUCT_VERSION],
            supplier = options[ProductOptionKeys.SUPPLIER],
            origin = options[ProductOptionKeys.ORIGIN],
            license = options[ProductOptionKeys.LICENSE],
            author = options[ProductOptionKeys.AUTHOR],
            appSigningCertSha256 = options[ProductOptionKeys.APP_SIGNING_CERT],
        )

        /** The writer context of one run. */
        public fun context(inv: Inventory, request: OutputRequest): OutputContext = OutputContext(
            inventory = inv,
            product = declarations(inv.runInfo.effectiveOptions),
            submissionColumns = if (inv.runInfo.effectiveOptions[ProductOptionKeys.SUBMISSION_COLUMNS] == FULL) SubmissionColumns.FULL else SubmissionColumns.TABLE9,
            appendixT = if (inv.runInfo.effectiveOptions[ProductOptionKeys.APPENDIX_T] == PER_ASSET) AppendixTMode.PER_ASSET else AppendixTMode.SUMMARY,
            appLabel = request.appLabel,
            runDate = request.runDate,
            reproducible = request.reproducible,
            timestamp = request.timestamp,
            anomalousInput = request.anomalousInput,
            topActions = request.topActions,
            deadlines = request.deadlines,
            orphanedSupplementRefs = request.orphanedSupplementRefs,
            unknownSigningBlocks = request.unknownSigningBlocks,
        )
    }
}
