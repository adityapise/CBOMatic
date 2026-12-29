package dev.cbomatic.outputs.appendixt

import dev.cbomatic.api.CoverageNotes
import dev.cbomatic.outputs.Utf8Out
import dev.cbomatic.outputs.csv.AppendixTMode
import dev.cbomatic.outputs.csv.CsvDocument
import dev.cbomatic.outputs.csv.CsvLayout
import dev.cbomatic.outputs.csv.Disclaimer
import dev.cbomatic.outputs.csv.Fallback
import dev.cbomatic.outputs.csv.OutputContext
import dev.cbomatic.outputs.csv.Table9Group
import dev.cbomatic.outputs.csv.Table9Row
import dev.cbomatic.outputs.csv.Table9Rows
import dev.cbomatic.outputs.report.RsaText
import dev.cbomatic.outputs.sanitise.Sanitiser
import java.io.OutputStream
import java.util.Locale

/**
 * `sbi-appendix-t.csv` (§8.6, A.7): the SBI vertical form with columns `Sr.`, `Cryptographic Asset Type`,
 * `Data Field`, `Details`, `[CBOMatic] Coverage`. Groups 1–4 are the Table 9 groups with their field names as rows;
 * group 5 is CBOMatic's "Inventory information". `Sr.` labels and row order come from the layout file.
 */
public object AppendixTCsv {
    public const val FILE_NAME: String = "sbi-appendix-t.csv"

    /** How the form is named on first mention in other outputs (owner, M0-13 D4). */
    public fun formName(ctx: OutputContext): String = "SBI Appendix-T (CBOM format, RFP ${ctx.layout.sbiAppendixT.rfp})"

    private const val MAX_VALUES = 10

    /** Header and data rows before CSV escaping. */
    public fun table(ctx: OutputContext, rows: Table9Rows = Table9Rows(ctx)): Pair<List<String>, List<List<String>>> {
        return header(ctx) to data(ctx, rows).toList()
    }

    internal fun header(ctx: OutputContext): List<String> = ctx.layout.sbiAppendixT.columns + CsvLayout.COVERAGE

    /** The data rows of [table], built one at a time (`per-asset` mode repeats a block for every asset). */
    internal fun data(ctx: OutputContext, rows: Table9Rows): Sequence<List<String>> = sequence {
        val form = ctx.layout.sbiAppendixT
        val cov = rows.coverage
        for (g in form.groups) {
            val group = Table9Group.entries.first { it.layoutName == g.assetType }
            val number = g.sr.trimEnd('.')
            val fields = ctx.layout.group(group.layoutName).fields
            if (ctx.appendixT == AppendixTMode.PER_ASSET && rows.count(group) > 0) {
                rows.sequence(group).forEachIndexed { ai, r ->
                    val where = if (r.asset.storedOnlyInLibraryOrNativeFiles) {
                        "${Table9Rows.ONLY_BUNDLED.replaceFirstChar { it.uppercase(Locale.ROOT) }}: ${rows.owners(r.asset).joinToString("; ")}"
                    } else {
                        ""
                    }
                    yield(listOf("$number.${ai + 1}", g.assetType, "", where, cov))
                    fields.forEachIndexed { fi, f -> yield(listOf("$number.${ai + 1}.${fi + 1}", "", f, r.table9[fi], cov)) }
                }
            } else {
                val assets = rows.rows(group)
                yield(listOf(g.sr, g.assetType, "", if (rows.bundled(group) > 0) rows.countText(group) else "", cov))
                fields.forEachIndexed { fi, f -> yield(listOf("$number.${fi + 1}", "", f, summary(rows, group, assets, fi), cov)) }
            }
        }
        val inv = form.inventoryGroup
        val number = inv.sr.trimEnd('.')
        yield(listOf(inv.sr, inv.label, "", "", cov))
        val values = inventory(ctx)
        require(values.size == inv.rows.size) { "inventory group has ${inv.rows.size} rows" }
        inv.rows.forEachIndexed { i, label -> yield(listOf("$number.${i + 1}", "", label, values[i], cov)) }
    }

    /** What the note rows of a library add: SBI's form is for a whole app. */
    public const val LIBRARY_NOTE: String = "SBI's Appendix-T form covers the whole app. This file covers only the library."

    internal fun notice(ctx: OutputContext): List<List<String>> =
        if (ctx.words.library) listOf(listOf("# $LIBRARY_NOTE")) else emptyList()

    /** Writes the file to [out]. */
    public fun write(ctx: OutputContext, rows: Table9Rows, out: OutputStream): Unit =
        CsvDocument.write(ctx, header(ctx), data(ctx, rows), out, notice(ctx), below = rows.bundledNotice() + RsaText.notices(ctx))

    /** The encoded file. */
    public fun write(ctx: OutputContext, rows: Table9Rows = Table9Rows(ctx)): ByteArray = Utf8Out.bytes { write(ctx, rows, it) }

    /**
     * Summary-mode `Details` (A.7): `<n> distinct: v1; v2; …` (at most 10 values, then `; … (+k more)`), then
     * ` See submission.html section "<Group>" and certin-<group>.csv.`; when every value is footnoted, the single
     * footnoted value (`not visible in the app binary [F3]` in A.7) followed by ` for all <n> assets`.
     */
    public fun summary(rows: Table9Rows, group: Table9Group, assets: List<Table9Row>, field: Int): String {
        if (assets.isEmpty()) return rows.emptyText(group)
        val values = assets.map { it.table9[field] }
        if (values.all { Fallback.isFootnoted(it) }) {
            val single = values.distinct().singleOrNull()
            // A library's different footnoted values are listed: "declare it" would say what Table 9 does not.
            if (single != null || !rows.library) return "${single ?: rows.fallback.DECLARE} for all ${assets.size} assets"
        }
        val distinct = values.filter { it.isNotEmpty() }.distinct().sortedWith(compareBy<String> { it.lowercase(Locale.ROOT) }.thenBy { it })
        val shown = distinct.take(MAX_VALUES).joinToString("; ")
        val more = if (distinct.size > MAX_VALUES) "; … (+${distinct.size - MAX_VALUES} more)" else ""
        val file = rows.fileName(group)
        return "${distinct.size} distinct: $shown$more See submission.html section \"${group.layoutName}\" and $file."
    }

    private fun inventory(ctx: OutputContext): List<String> {
        val inv = ctx.inventory
        val c = inv.coverage
        val ordered = if (ctx.words.library) CoverageNotes.rsaFirst(c.signals) else c.signals
        val signals = ordered.map { Sanitiser.cap(it.code) }.distinct()
        val coverage = "${c.level}, ${Disclaimer.share(inv)}% of code bytes" + if (signals.isEmpty()) "" else "; ${signals.joinToString("; ")}"
        val tool = inv.toolInfo
        val pack = if (tool.rulePack.custom) "custom policy" else "${Sanitiser.cap(tool.rulePack.id)} ${Sanitiser.cap(tool.rulePack.version)}"
        return listOf(
            coverage,
            Sanitiser.cap(inv.subject.provenance.artefactRole),
            Sanitiser.cap(inv.subject.sha256),
            ctx.product.author?.takeIf { it.isNotBlank() }?.let { Sanitiser.cap(it) } ?: ctx.fallback.DECLARE,
            "CBOMatic ${Sanitiser.cap(tool.version)}; rule pack $pack (${tool.rulePack.date})",
        )
    }
}
