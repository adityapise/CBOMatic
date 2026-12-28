package dev.cbomatic.outputs.html

import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CodeMeanings
import dev.cbomatic.api.CoverageNotes
import dev.cbomatic.api.exit
import dev.cbomatic.outputs.Utf8Out
import dev.cbomatic.outputs.appendixt.AppendixTCsv
import dev.cbomatic.outputs.csv.AppendixTMode
import dev.cbomatic.outputs.csv.CsvOutputs
import dev.cbomatic.outputs.csv.Disclaimer
import dev.cbomatic.outputs.csv.Footnote
import dev.cbomatic.outputs.csv.OutputContext
import dev.cbomatic.outputs.csv.ProductCsv
import dev.cbomatic.outputs.csv.Table9Csv
import dev.cbomatic.outputs.csv.Table9Group
import dev.cbomatic.outputs.csv.Table9Rows
import dev.cbomatic.outputs.result.ResultLines
import dev.cbomatic.outputs.sanitise.Sanitiser
import dev.cbomatic.outputs.summary.SummaryJson
import java.io.OutputStream
import java.util.Locale

/**
 * `submission/submission.html` (DESIGN §8.7, A.10): the printable page for the bank, meant for Print → Save as PDF on
 * the vendor's letterhead. Sections, each starting a new printed page:
 * 1. coverage box (class `coverage not-full`, red, when the level is not FULL) and artefact role;
 * 2. the Table 8 product block (rows of `certin-product.csv`);
 * 3. the Appendix-T form in summary mode, then the four Table 9 tables inline (rows of `certin-<group>.csv`), so no
 *    other file is referenced;
 * 4. footnotes F1–F7, disclaimer, tool and rule-pack versions, evaluation date, artefact SHA-256;
 * 5. an empty "Authorised signatory / name / date / seal" block.
 *
 * Table cells come from the CSV writers before CSV escaping (input parts already capped) and are HTML-escaped here.
 */
public object SubmissionHtml {
    public const val FILE_NAME: String = "submission.html"
    public const val PATH: String = "${CsvOutputs.SUBMISSION}/$FILE_NAME"

    /** Class of the coverage box; [NOT_FULL_CLASS] is added when the level is not FULL. */
    public const val COVERAGE_CLASS: String = "coverage"
    public const val NOT_FULL_CLASS: String = "not-full"
    public const val FULL_CLASS: String = "full"

    /** At most this many coverage signals in the box; the rest are counted. */
    private const val MAX_SIGNALS = 10

    /** Rows of the empty signature block (§8.7 item 5). */
    public val SIGNATURE_ROWS: List<String> = listOf("Authorised signatory", "Name", "Date", "Seal")

    /** Writes the file to [out], section by section. */
    public fun write(ctx: OutputContext, rows: Table9Rows, out: OutputStream): Unit = Utf8Out.write(out) { render(ctx, rows, it) }

    public fun write(ctx: OutputContext, rows: Table9Rows = Table9Rows(ctx)): ByteArray = Utf8Out.bytes { write(ctx, rows, it) }

    public fun text(ctx: OutputContext, rows: Table9Rows = Table9Rows(ctx)): String = buildString { render(ctx, rows, this) }

    private fun render(ctx: OutputContext, rows: Table9Rows, out: Appendable) {
        val inv = ctx.inventory
        val sub = inv.subject
        val name = sub.appId ?: sub.fileName
        val version = sub.versionName ?: "unknown"
        val doc = HtmlDoc("CBOMatic CBOM submission: $name $version (${sub.versionCode ?: 0})", out)
        coverage(doc, ctx, name, version)
        product(doc, ctx, rows)
        appendixT(doc, ctx, rows)
        Table9Group.entries.forEach { table9(doc, rows, it) }
        notes(doc, ctx)
        signature(doc)
        doc.finish()
    }

    private fun coverage(doc: HtmlDoc, ctx: OutputContext, name: String, version: String) {
        val inv = ctx.inventory
        val c = inv.coverage
        doc.section("coverage")
        doc.heading(1, "CBOMatic CBOM submission: ${HtmlDoc.code(name)} ${HtmlDoc.code(version)} (${inv.subject.versionCode ?: 0})")
        doc.heading(2, "Coverage and artefact role")
        if (c.level == CoverageLevel.FULL) doc.openDiv(COVERAGE_CLASS, FULL_CLASS) else doc.openDiv(COVERAGE_CLASS, NOT_FULL_CLASS)
        doc.p("<strong>Coverage: ${c.level}</strong> (${Disclaimer.share(inv)}% of code bytes analysed)")
        doc.p(ResultLines.submission(inv.runInfo.exit), ResultLines.RESULT_CLASS)
        if (!inv.runInfo.scanComplete) doc.p("<strong>Partial scan:</strong> the scan did not complete; the tables below are incomplete.")
        if (c.level != CoverageLevel.FULL) doc.p("This inventory is a lower bound: parts of the code could not be analysed.")
        val signals = CoverageNotes.strongest(c.signals, MAX_SIGNALS).map { s ->
            HtmlDoc.code(s.code) + if (s.detail.isBlank()) "" else ": " + Sanitiser.htmlText(CodeMeanings.labelled(s.detail))
        }
        val more = c.signals.size - MAX_SIGNALS
        doc.list((if (more > 0) signals + "(+$more more; the vendor's report lists all)" else signals).asSequence())
        CoverageNotes.frameworks(c).forEach { doc.p(HtmlDoc.own(CoverageNotes.crossPlatform(it))) }
        if (inv.subject.sdkSubject != null) doc.p(HtmlDoc.own(CoverageNotes.SDK_IN_HOST))
        doc.p("Artefact role: ${HtmlDoc.code(inv.subject.provenance.artefactRole)}")
        doc.closeDiv()
        doc.p("Artefact: ${HtmlDoc.code(inv.subject.fileName)}, SHA-256 ${HtmlDoc.code(inv.subject.sha256)}")
    }

    private fun product(doc: HtmlDoc, ctx: OutputContext, rows: Table9Rows) {
        doc.section("table-8")
        doc.heading(2, "Product (CERT-In Table 8 field layout)")
        val (header, data) = ProductCsv.table(ctx, rows)
        table(doc, header, data.asSequence())
        ctx.aabAppSigning(HtmlDoc::code)?.let { doc.p("App-signing certificate: $it") }
    }

    private fun appendixT(doc: HtmlDoc, ctx: OutputContext, rows: Table9Rows) {
        doc.section("appendix-t")
        doc.heading(2, HtmlDoc.own(AppendixTCsv.formName(ctx)))
        doc.p("Summary form. The four CERT-In Table 9 tables follow in the next sections of this document.")
        val (header, data) = AppendixTCsv.table(ctx.copy(appendixT = AppendixTMode.SUMMARY), rows)
        table(doc, header, data.asSequence())
    }

    private fun table9(doc: HtmlDoc, rows: Table9Rows, group: Table9Group) {
        doc.section(group.layoutName.lowercase(Locale.ROOT))
        doc.heading(2, HtmlDoc.own(group.layoutName))
        doc.p(HtmlDoc.own("CERT-In Table 9 field layout; the same rows as ${rows.fileName(group)}."))
        table(doc, rows.header(group), Table9Csv.data(group, rows))
    }

    private fun notes(doc: HtmlDoc, ctx: OutputContext) {
        val inv = ctx.inventory
        val tool = inv.toolInfo
        doc.section("notes")
        doc.heading(2, "Footnotes, disclaimer and versions")
        doc.heading(3, "Footnotes")
        doc.list(Footnote.entries.asSequence().map { HtmlDoc.own("${it.tag} ${it.text}") })
        doc.heading(3, "Disclaimer")
        doc.p(Sanitiser.htmlComposed(Disclaimer.text(ctx)))
        doc.heading(3, "Tool, rule pack and artefact")
        val pack = SummaryJson.rulePack(inv)
        doc.table(
            listOf("Field", "Value"),
            sequenceOf(
                listOf("Tool", "CBOMatic ${HtmlDoc.code(tool.version)}"),
                listOf("Rule pack", "${HtmlDoc.code(pack)} (${tool.rulePack.date})"),
                listOf("Pin-db date", tool.pinDbDate.toString()),
                listOf("Evaluation date", inv.runInfo.asOf.toString()),
                listOf("Generated on", if (ctx.reproducible || ctx.runDate == null) Disclaimer.REPRODUCIBLE_DATE else ctx.runDate.toString()),
                listOf("Artefact", HtmlDoc.code(inv.subject.fileName)),
                listOf("Artefact SHA-256", HtmlDoc.code(inv.subject.sha256)),
                listOf("Artefact role", HtmlDoc.code(inv.subject.provenance.artefactRole)),
                listOf("Non-default options", Sanitiser.htmlComposed(Disclaimer.nonDefault(inv))),
            ),
        )
    }

    private fun signature(doc: HtmlDoc) {
        doc.section("signature")
        doc.heading(2, "Authorised signatory")
        doc.table(emptyList(), SIGNATURE_ROWS.asSequence().map { listOf(HtmlDoc.own(it), "") }, "sign")
    }

    private fun table(doc: HtmlDoc, header: List<String>, data: Sequence<List<String>>) =
        doc.table(header.map { Sanitiser.htmlComposed(it) }, data.map { r -> r.map { Sanitiser.htmlComposed(it) } })
}
