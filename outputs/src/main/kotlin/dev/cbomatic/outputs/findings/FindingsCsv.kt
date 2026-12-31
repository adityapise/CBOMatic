package dev.cbomatic.outputs.findings

import dev.cbomatic.api.ActionOwner
import dev.cbomatic.api.Asset
import dev.cbomatic.api.ComponentNote
import dev.cbomatic.api.CoverageNotes
import dev.cbomatic.api.RelationKind
import dev.cbomatic.api.RsaToday
import dev.cbomatic.api.RuleHit
import dev.cbomatic.api.Severity
import dev.cbomatic.api.SigningNotes
import dev.cbomatic.api.UnknownSigningBlock
import dev.cbomatic.outputs.Utf8Out
import dev.cbomatic.outputs.csv.CsvDocument
import dev.cbomatic.outputs.csv.CsvLayout
import dev.cbomatic.outputs.csv.OutputContext
import dev.cbomatic.outputs.csv.Table9Rows
import dev.cbomatic.outputs.report.RsaText
import dev.cbomatic.outputs.sanitise.Sanitiser
import java.io.OutputStream
import java.util.Locale

/**
 * `internal/findings.csv` (§8.6, A.7): one row per rule hit, on assets and on components (component notes).
 * Unknown signing blocks (§5.4) are INFO rows without an asset.
 * Rows sort by asset name, then bomRef (A.7 row order), then the hit order (severity, rule ID).
 */
public object FindingsCsv {
    public const val FILE_NAME: String = "findings.csv"

    /** One row before its cells are built: the sort keys and [cells]. */
    private class Line(val name: String, val ref: String, val order: Int, val cells: () -> List<String>)

    /** The data rows before CSV escaping, built one at a time. */
    private fun data(ctx: OutputContext, rows: Table9Rows): Sequence<List<String>> {
        val inv = ctx.inventory
        val lines = inv.assets.flatMap { a ->
            val name = Sanitiser.cap(a.name)
            a.ruleHits.mapIndexed { i, h -> Line(name, a.bomRef, i) { cells(a, name, h, rows) } }
        } + inv.componentNotes.mapIndexed { i, n ->
            val name = rows.ownerName(n.componentRef)
            Line(name, n.componentRef, i) { cells(n, name, rows) }
        } + ctx.unknownSigningBlocks.mapIndexed { i, b -> Line(Sanitiser.cap(b.detail), "", i) { cells(b, rows) } }
        if (lines.isNotEmpty()) return lines.sortedWith(ORDER).asSequence().map { it.cells() }
        val text = "No rule hits in analysed code (coverage: ${inv.coverage.level}, " +
            "${CoverageNotes.share(CoverageNotes.basisPoints(inv.coverage))}% of code bytes)."
        val header = CsvLayout.FINDINGS_COLUMNS
        return sequenceOf(CsvDocument.emptyRow(header.size, text, header.indexOf(COVERAGE), rows.coverage))
    }

    private fun cells(a: Asset, name: String, h: RuleHit, rows: Table9Rows): List<String> {
        // A hit that only some places prove names those places, their owners, usage and confidence (F02a).
        val at = if (h.places.isEmpty()) a else a.copy(occurrences = h.places, occurrencesOmitted = h.placesOmitted)
        return listOf(a.bomRef, name, a.status.name, a.quantumStatus.name, rsaCell(a, h, rows)) + hit(h) + listOf(
            rows.owners(at).joinToString("; "), rows.usages(at).joinToString("; "), rows.confidences(at).joinToString("; "),
            rows.coverage, rows.evidence(at), Sanitiser.cap(h.whatToDo) + rows.useNotKnown(a, h),
        )
    }

    /** F02m: a shipped private key that is or may be RSA, and the algorithm of its size, do not read as fine. */
    private fun rsaCell(a: Asset, h: RuleHit, rows: Table9Rows): String {
        rows.keyWarnings[a.bomRef]?.let { return it }
        val value = RsaToday.ofRow(a, h) ?: return notOfRow(a, rows)
        return RsaText.withSizeNote(value.text, a, rows.shippedRsaSizes)
    }

    /** F02b: a key has no value of its own; the row of its RSA algorithm has it. */
    private fun notOfRow(a: Asset, rows: Table9Rows): String =
        if (rows.related(a, RelationKind.ALGORITHM).any { it.rsaToday != null }) SEE_ALGORITHM else NOT_RSA

    private fun cells(n: ComponentNote, name: String, rows: Table9Rows): List<String> =
        listOf(n.componentRef, name, "", "", "") + hit(n.hit) + listOf(name, "", "", rows.coverage, "", Sanitiser.cap(n.hit.whatToDo))

    /** An unknown signing block (§5.4): a fact about the file, so no asset, no status and no owner. */
    private fun cells(b: UnknownSigningBlock, rows: Table9Rows): List<String> = listOf(
        "", Sanitiser.cap(b.detail), "", "", "", Severity.INFO.name, Table9Rows.actionOwner(ActionOwner.NONE), SigningNotes.UNKNOWN_BLOCK, "",
        "", "", "", rows.coverage, Sanitiser.cap(b.location), SigningNotes.UNKNOWN_BLOCK_TODO,
    )

    /** Writes the file to [out]. */
    public fun write(ctx: OutputContext, rows: Table9Rows, out: OutputStream): Unit =
        CsvDocument.write(ctx, CsvLayout.FINDINGS_COLUMNS, data(ctx, rows), out, below = rows.bundledNotice())

    /** The encoded file. */
    public fun write(ctx: OutputContext, rows: Table9Rows = Table9Rows(ctx)): ByteArray = Utf8Out.bytes { write(ctx, rows, it) }

    /** Severity, Vendor action, Rule ID, CWE. */
    private fun hit(h: RuleHit): List<String> =
        listOf(h.severity.name, Table9Rows.actionOwner(h.actionOwner), Sanitiser.cap(h.ruleId), h.cwe.joinToString("; ") { Sanitiser.cap(it) })

    private const val COVERAGE = "Coverage"
    private const val NOT_RSA = "n/a"
    private const val SEE_ALGORITHM = "see the algorithm row"
    private val ORDER: Comparator<Line> =
        compareBy<Line> { it.name.lowercase(Locale.ROOT) }.thenBy { it.ref.lowercase(Locale.ROOT) }.thenBy { it.ref }.thenBy { it.order }
}
