package dev.cbomatic.outputs.readme

import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CodeMeanings
import dev.cbomatic.api.CoverageNotes
import dev.cbomatic.api.exit
import dev.cbomatic.outputs.Utf8Out
import dev.cbomatic.outputs.csv.Disclaimer
import dev.cbomatic.outputs.csv.Footnote
import dev.cbomatic.outputs.csv.OutputContext
import dev.cbomatic.outputs.csv.Table9Group
import dev.cbomatic.outputs.csv.Table9Rows
import dev.cbomatic.outputs.csv.Words
import dev.cbomatic.outputs.report.RsaText
import dev.cbomatic.outputs.report.ScanCounts
import dev.cbomatic.outputs.result.ResultLines
import dev.cbomatic.outputs.sanitise.Sanitiser
import java.io.OutputStream

/** One Table 9 cell still marked `[F2]` or `[F3]`. */
public data class OpenItem(val bomRef: String, val name: String, val field: String, val code: Footnote)

/**
 * `READ-ME-FIRST.txt` (DESIGN §8.1, A.10): UTF-8, LF, every section always present. Input-derived values (file name,
 * asset names, signal details) go through the terminal sanitiser, so the file cannot carry control characters.
 */
public object ReadMeFirst {
    public const val PATH: String = "READ-ME-FIRST.txt"

    /** Signal lines shown in the coverage box before "(+n more …)". */
    public const val MAX_SIGNALS: Int = 10

    /**
     * Last line target. No usage-form URL exists yet (A.10 `<usage form URL>`); this text is the single place to put
     * it (auto-decision P19a).
     */
    public const val USAGE_FORM: String = "the usage form linked from the CBOMatic README"

    private const val RULE = "================================================================"
    private const val NAME_WIDTH = 25

    /** Writes the file to [out]; [outputs] are the paths written in this run (they decide which file lines appear). */
    public fun write(ctx: OutputContext, outputs: Collection<String>, out: OutputStream): Unit = Utf8Out.write(out) { render(ctx, outputs, it) }

    public fun text(ctx: OutputContext, outputs: Collection<String>): String = buildString { render(ctx, outputs, this) }

    private fun render(ctx: OutputContext, outputs: Collection<String>, out: Appendable) {
        val inv = ctx.inventory
        val c = inv.coverage
        val items = openItems(ctx)
        with(out) {
            line("CBOMatic ${t(inv.toolInfo.version)} - results for ${t(inv.subject.fileName)} (SHA-256 ${t(inv.subject.sha256)})")
            line(RULE)
            val library = inv.subject.library
            library?.let {
                line(CoverageNotes.LIBRARY_SCANNED)
                val version = it.version?.let { v -> "${t(v)} (from ${it.versionSource})" }
                    ?: ("not determined" + (it.codeVersion?.let { v -> " (version text in the code: ${t(v)})" } ?: ""))
                line("Library: ${t(it.name)} (from ${it.nameSource}), version $version")
                line(CoverageNotes.LIBRARY_NOT_CHECKED)
            }
            line("COVERAGE: ${c.level} (${Disclaimer.share(inv)}% of code bytes analysed)")
            val chosen = CoverageNotes.strongest(c.signals, MAX_SIGNALS)
            (if (library != null) CoverageNotes.rsaFirst(chosen) else chosen)
                .forEach { line("  ${signal(it.code, ctx.words.worded(CodeMeanings.labelled(it.detail), it.entries))}") }
            if (c.signals.size > MAX_SIGNALS) line("  (+${c.signals.size - MAX_SIGNALS} more, see internal/report.md)")
            if (!inv.runInfo.scanComplete) line("PARTIAL SCAN: some units did not finish. Read 'Coverage' in internal/report.md.")
            if (c.level != CoverageLevel.FULL) line("This inventory is a lower bound. Read 'Coverage' in internal/report.md.")
            CoverageNotes.frameworks(c).forEach { line(CoverageNotes.crossPlatform(it, library != null)) }
            CoverageNotes.protectorNames(c).forEach { line(t(CoverageNotes.protectedGuidance(it)) + ".") }
            if (inv.subject.sdkSubject != null) line(CoverageNotes.SDK_IN_HOST)
            ctx.aabAppSigning { t(it) }?.let { line("App-signing certificate: $it") }
            RsaText.sentence(ScanCounts(inv))?.let { line(it) }
            line(ResultLines.readMe(inv.exit))
            line("")
            line(if (library == null) "WHAT TO SEND TO THE BANK (folder submission/)" else "WHAT TO SEND (folder submission/)")
            submissionLines(outputs, ctx.words).forEach { line(it) }
            line("KEEP INTERNAL (folder internal/)")
            internalLines(outputs, ctx.words).forEach { line(it) }
            line("")
            // Said only when nothing at all was found; the coverage box above says how much was read.
            if (library != null && inv.assets.isEmpty()) line("No crypto calls found in the code that was analysed.")
            line("OPEN ITEMS TO FILL BEFORE SUBMITTING (${items.size})")
            items.forEach { line("  ${t(it.bomRef)}  ${t(it.name)}  ${it.field}  ${it.code.tag}") }
            if (items.any { it.code == Footnote.F3 }) {
                line("  [F3] items: add them to your supplement file (start from examples/supplement.example.yaml;")
                line("  see docs/supplement.md), then re-run with --supplement FILE")
            }
            if (items.any { it.code == Footnote.F2 }) {
                val why = "not determined: the scan could not read the value"
                line("  [F2] items: $why (see FOOTNOTES).")
            }
            line("ORPHANED SUPPLEMENT ENTRIES (${ctx.orphanedSupplementRefs.size})")
            ctx.orphanedSupplementRefs.forEach { line("  ${t(it)}  (no matching asset in this scan)") }
            line("")
            line("FOOTNOTES")
            Footnote.entries.forEach { line("  ${it.name}: ${it.text(ctx.words)}") }
            line("")
            line(Sanitiser.terminalText(Disclaimer.text(ctx)))
            line("Tell us if a bank accepted or rejected this CBOM: $USAGE_FORM (opens nothing automatically).")
        }
    }

    /** Every Table 9 cell still marked `[F2]` or `[F3]`, in Table 9 group order, then row order, then field order. */
    public fun openItems(ctx: OutputContext): List<OpenItem> {
        val rows = Table9Rows(ctx)
        return Table9Group.entries.flatMap { g ->
            val fields = ctx.layout.group(g.layoutName).fields
            rows.sequence(g).flatMap { r ->
                r.table9.mapIndexedNotNull { i, cell ->
                    val code = when {
                        cell.contains(Footnote.F3.tag) -> Footnote.F3
                        cell.contains(Footnote.F2.tag) -> Footnote.F2
                        else -> null
                    }
                    code?.let { OpenItem(r.asset.bomRef, r.name, fields[i], it) }
                }
            }
        }
    }

    private fun submissionLines(outputs: Collection<String>, words: Words): List<String> = buildList {
        if ("submission/submission.html" in outputs) add(entry("submission.html", "Print -> Save as PDF on your letterhead, sign the last page."))
        if ("submission/cbom.cdx.json" in outputs) add(entry("cbom.cdx.json", "CycloneDX 1.7 CBOM (machine-readable)."))
        if (outputs.any { it.startsWith("submission/certin-") }) {
            add(entry("certin-*.csv", "CERT-In Table 9 field layout, one file per group, plus Table 8 product data."))
        }
        if ("submission/sbi-appendix-t.csv" in outputs) add(entry("sbi-appendix-t.csv", "SBI Appendix-T form." + if (words.library) " SBI's form covers the whole app. This file covers only the library." else ""))
        if ("submission/cbom.xlsx" in outputs) {
            add(entry("cbom.xlsx", "Excel workbook: the CSV tables and the PSB component form."))
            add(entry("", "Fill every \"Vendor to declare\" and \"Vendor to confirm\" first."))
        }
        if (isEmpty()) add("  (no submission files selected with --format)")
    }

    private fun internalLines(outputs: Collection<String>, words: Words): List<String> = buildList {
        val reports = listOf("report.html", "report.md").filter { "internal/$it" in outputs }
        val findings = "internal/findings.csv" in outputs
        when {
            reports.isNotEmpty() -> add(
                entry(reports.joinToString(", "), "Findings, what to do, coverage." + if (findings) "  findings.csv: one row per rule hit." else ""),
            )
            findings -> add(entry("findings.csv", "One row per rule hit."))
        }
        if ("internal/rbi-annex-iii.csv" in outputs) {
            add(entry("rbi-annex-*.csv", "Unfinished drafts on an RBI committee report layout. Not an RBI form."))
            add(entry("", "Complete and check them first; send them only if the bank asks."))
        }
        if ("internal/summary.json" in outputs) {
            add(entry("summary.json", "For CI.  scan.log: technical log (no ${words.noun} content)."))
        } else {
            add(entry("scan.log", "Technical log (no ${words.noun} content)."))
        }
    }

    private fun entry(name: String, text: String): String = "  " + name.padEnd(NAME_WIDTH) + text

    private fun signal(code: String, detail: String): String = if (detail.isBlank()) t(code) else "${t(code)}: ${t(detail)}"

    private fun t(v: String): String = Sanitiser.terminal(v)

    private fun Appendable.line(s: String) {
        append(s).append('\n')
    }
}
