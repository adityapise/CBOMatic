package dev.cbomatic.outputs.report

import dev.cbomatic.api.ActionOwner
import dev.cbomatic.api.Asset
import dev.cbomatic.api.CodeMeanings
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageNotes
import dev.cbomatic.api.Severity
import dev.cbomatic.api.SigningNotes
import dev.cbomatic.api.UnknownSigningBlock
import dev.cbomatic.api.VendorAction
import dev.cbomatic.api.exit
import dev.cbomatic.outputs.csv.Disclaimer
import dev.cbomatic.outputs.csv.OutputContext
import dev.cbomatic.outputs.csv.Table9Group
import dev.cbomatic.outputs.csv.Table9Rows
import dev.cbomatic.outputs.result.ResultLines
import dev.cbomatic.outputs.summary.SummaryJson
import java.util.Locale

/**
 * The report content of DESIGN §8.8 / A.10, written once against [ReportMarkup] so `report.md` and `report.html`
 * have the same sections, order and section ids. Input-derived values go through [ReportMarkup.code] or
 * [ReportMarkup.cell]; rule-pack texts through [ReportMarkup.prose]; fixed texts from other objects through
 * [ReportMarkup.own]. The short literal fragments written here contain no markup characters.
 */
internal class ReportBody(private val ctx: OutputContext, private val m: ReportMarkup) {
    private val inv = ctx.inventory
    private val counts = ScanCounts(inv)
    private val rows = Table9Rows(ctx)
    private var assetNumber = 0

    private fun code(v: String): String = m.code(v)

    private fun cell(v: String): String = m.cell(v)

    private fun prose(v: String): String = m.prose(v)

    private fun o(text: String): String = m.own(text)

    fun render() {
        val sub = inv.subject
        val name = sub.appId ?: sub.fileName
        val version = sub.versionName ?: UNKNOWN
        m.begin(
            ReportMarkdown.coverageText(inv),
            "CBOMatic report: ${code(name)} ${code(version)} (${sub.versionCode ?: 0})",
            "CBOMatic report: $name $version (${sub.versionCode ?: 0})",
        )
        header()
        summary()
        assets()
        capabilities()
        protector()
        coverage()
        m.h2("method-and-limits", "Method and limits")
        m.fixedText(ReportMarkdown.METHOD_AND_LIMITS)
        m.h2("disclaimer", "Disclaimer")
        m.para(Disclaimer.text(ctx, { code(it) }, { code(it) }))
        m.end()
    }

    // ---- header -------------------------------------------------------------------------------------------------

    private fun header() {
        m.h2("header", "Header")
        val sub = inv.subject
        val t = inv.toolInfo
        table(
            "Field", "Value",
            listOf(
                "Artefact" to cell(sub.fileName),
                "SHA-256" to cell(sub.sha256),
                "Input kind" to sub.kind.id.uppercase(Locale.ROOT),
                "Package" to (sub.appId?.let { cell(it) } ?: UNKNOWN),
                "Version" to "${sub.versionName?.let { cell(it) } ?: UNKNOWN} (${sub.versionCode ?: 0})",
                "Evaluation date" to inv.runInfo.asOf.toString(),
                "Generated on" to (if (ctx.reproducible || ctx.runDate == null) Disclaimer.REPRODUCIBLE_DATE else ctx.runDate.toString()),
                "Artefact role" to cell(sub.provenance.artefactRole),
                "Tool" to "CBOMatic ${cell(t.version)}",
                "Rule pack" to "${cell(SummaryJson.rulePack(inv))} (${t.rulePack.date})",
                "Pin-db date" to t.pinDbDate.toString(),
                "Scan complete" to if (inv.runInfo.scanComplete) "yes" else "no (partial scan)",
                "Exit" to ResultLines.reportCell(inv.runInfo.exit, m),
            ) + listOfNotNull(
                ctx.aabAppSigning { cell(it) }?.let { "App-signing certificate" to it },
                sub.sdkSubject?.let { s -> "SDK subject" to (s.name?.let { cell(it) } ?: cell(s.packages.joinToString(", "))) },
            ),
        )
        m.gap()
        val notes = buildList {
            if (inv.runInfo.warnings.any { it.startsWith("CBM-W001") }) add(o("Debug build: SBI expects a release build."))
            if (sub.provenance.artefactRole == "shipped" && CoverageNotes.protectorNames(inv.coverage).isNotEmpty()) add(o(CoverageNotes.PROTECTED_HEADER))
            CoverageNotes.frameworks(inv.coverage).forEach { add(o(CoverageNotes.crossPlatform(it))) }
        }
        m.bullets(notes)
        if (inv.runInfo.warnings.isNotEmpty()) {
            if (notes.isNotEmpty()) m.gap()
            m.para("Warnings:")
            m.gap()
            m.bullets(inv.runInfo.warnings.map { code(it) })
        }
    }

    // ---- summary ------------------------------------------------------------------------------------------------

    private fun summary() {
        m.h2("summary", "Summary")
        m.h3("counts", "Counts by status, quantum status and severity")
        m.para("Assets counted: ${counts.counted.size} (CALLED/CONFIG only; protector findings are listed separately).")
        m.gap()
        table("Status", "Assets", counts.byStatus.map { (k, v) -> k.name to v.toString() })
        m.gap()
        table("Quantum status", "Assets", counts.byQuantumStatus.map { (k, v) -> k.name to v.toString() })
        m.gap()
        table("Severity", "Rule hits", counts.bySeverity.map { (k, v) -> k.name to v.toString() })
        group("fix-before-release", "Fix before release", setOf(VendorAction.FIX_BEFORE_RELEASE))
        group("plan-dated", "Plan (dated)", setOf(VendorAction.PLAN))
        group("depends-on-platform-or-library", "Depends on Android/Play or a library owner", setOf(VendorAction.PLATFORM, VendorAction.LIBRARY_OWNER))
        group("information", "Information", setOf(VendorAction.INFORMATION), ctx.unknownSigningBlocks.map(::unknownBlock))
        m.h3("top-5-actions", "Top 5 actions")
        val top = counts.topActions(ctx.topActions)
        if (top.isEmpty()) m.para(NONE)
        m.numbered(
            top.map { a ->
                "${a.hit.severity} ${code(a.hit.ruleId)} on ${code(counts.nameOf(a.bomRef))} (${code(a.bomRef)}): ${prose(a.hit.whatToDo)}"
            },
        )
        m.h3("dated-deadlines", "Dated deadlines")
        val hitRules = counts.hits.map { it.hit.ruleId }.toSet()
        val deadlines = ctx.deadlines.filter { it.ruleId in hitRules }.sortedBy { it.ruleId }
        if (deadlines.isEmpty()) {
            m.para("No dated deadlines for the rules that hit.")
        } else {
            m.table(
                listOf("Rule", "Deprecated after", "Disallowed after", "Jurisdiction"),
                deadlines.map { d ->
                    listOf(cell(d.ruleId), d.deprecatedAfter?.toString() ?: "", d.disallowedAfter?.toString() ?: "", d.jurisdiction?.let { prose(it) } ?: "")
                },
            )
        }
    }

    /** §5.4: a fact about the file, not a rule hit, so the counts do not include it. */
    private fun unknownBlock(b: UnknownSigningBlock): String =
        "${Severity.INFO} ${code(SigningNotes.UNKNOWN_BLOCK)}: ${code(b.detail)} in ${code(b.location)}. ${o(SigningNotes.UNKNOWN_BLOCK_TODO)}"

    private fun group(id: String, title: String, actions: Set<VendorAction>, facts: List<String> = emptyList()) {
        m.h3(id, o(title))
        val hits = counts.hits.filter { VendorAction.of(it.hit) in actions }
        if (hits.isEmpty() && facts.isEmpty()) m.para(NONE)
        m.bullets(
            hits.asSequence().map { h ->
                val where = if (h.onComponent) "component" else "asset"
                val tag = if (actions.size > 1) " (${o(VendorAction.of(h.hit).label)})" else ""
                val platform = if (h.hit.actionOwner == ActionOwner.PLATFORM) " $PLATFORM_NOTE." else ""
                "${h.hit.severity} ${code(h.hit.ruleId)}$tag on $where ${code(h.name)} (${code(h.ref)}): ${prose(h.hit.message)}$platform"
            } + facts,
        )
    }

    // ---- assets -------------------------------------------------------------------------------------------------

    private fun assets() {
        m.h2("assets", "Assets")
        Table9Group.entries.forEach { g ->
            val inGroup = counts.counted.filter { (Table9Rows.groupOf(it) ?: Table9Group.KEYS) == g }
                .sortedWith(compareBy<Asset> { it.name.lowercase(Locale.ROOT) }.thenBy { it.bomRef.lowercase(Locale.ROOT) }.thenBy { it.bomRef })
            if (inGroup.isEmpty()) {
                m.gap()
                m.para(o(CoverageNotes.emptyGroup(g.layoutName, inv.coverage)))
            }
            inGroup.forEach { asset(g, it) }
        }
    }

    private fun asset(g: Table9Group, a: Asset) {
        assetNumber++
        m.h3("asset-$assetNumber", "${g.layoutName}: ${code(a.name)} (${code(a.bomRef)})")
        val worst = a.ruleHits.minByOrNull { it.severity.ordinal }?.severity?.name ?: "none"
        table(
            "Field", "Value",
            listOfNotNull(
                "Status" to a.status.name,
                "Quantum status" to a.quantumStatus.name,
                a.statusInheritedFrom?.let { "Status inherited from" to cell(it) },
                "Highest severity" to worst,
                "Owner" to rows.owners(a).joinToString(", ") { cell(it) }.ifEmpty { "none" },
                "Usage" to rows.usages(a).joinToString(", ").ifEmpty { "none" },
                "Confidence" to rows.confidences(a).joinToString(", ").ifEmpty { "none" },
                "Evidence" to rows.evidence(a).let { if (it.isEmpty()) "none" else cell(it) },
                "Source" to o(Table9Rows.source(a)),
            ),
        )
        m.gap()
        if (a.ruleHits.isEmpty()) m.bullets(listOf("No rule hits."))
        m.bullets(
            a.ruleHits.map { h ->
                val cwe = if (h.cwe.isEmpty()) "" else " CWE: " + h.cwe.joinToString(", ") { code(it) } + "."
                val sources = if (h.sources.isEmpty()) "" else " Sources: " + h.sources.joinToString("; ") { prose(it) } + "."
                "${h.severity} ${code(h.ruleId)} (${o(VendorAction.of(h).label)}): ${prose(h.message)} What to do: ${prose(h.whatToDo)}$cwe$sources"
            },
        )
    }

    // ---- capabilities and protector -----------------------------------------------------------------------------

    private fun capabilities() {
        m.h2("library-capabilities", "Library capabilities (not evidence of use)")
        val libs = inv.components.filter { it.kind != ComponentKind.PROTECTOR && it.capabilities.isNotEmpty() }
        val any = counts.capabilities.isNotEmpty() || libs.isNotEmpty() || counts.notes.isNotEmpty()
        if (!any) m.para("None found.")
        val items = counts.capabilities.asSequence().map { a ->
            "${code(a.name)} (${code(a.bomRef)}) in ${rows.owners(a).joinToString(", ") { code(it) }.ifEmpty { "unknown code" }}"
        } + libs.map { c ->
            val label = listOfNotNull(c.name, c.version).joinToString(" ")
            "${code(label)} contains ${c.capabilities.joinToString(", ") { code(it) }}"
        } + counts.notes.sortedWith(compareBy({ it.hit.severity.ordinal }, { it.componentRef }, { it.hit.ruleId })).map { n ->
            "Component note ${n.hit.severity} ${code(n.hit.ruleId)} on ${code(counts.nameOf(n.componentRef))}: ${prose(n.hit.message)} What to do: ${prose(n.hit.whatToDo)}"
        }
        m.bullets(items)
    }

    private fun protector() {
        m.h2("protector-findings", "Protector findings")
        val comps = inv.components.filter { it.kind == ComponentKind.PROTECTOR }
        if (comps.isEmpty() && counts.protectorHits.isEmpty()) {
            m.para(o("No protector findings. These are kept out of the app's counts."))
            return
        }
        m.para(o("Kept out of the app's counts."))
        m.gap()
        m.bullets(
            comps.asSequence().map { c -> "Protector ${code(listOfNotNull(c.name, c.version).joinToString(" "))}" } +
                counts.protectorHits.sortedWith(ScanCounts.HIT_ORDER).asSequence().map { h ->
                    "${h.hit.severity} ${code(h.hit.ruleId)} on ${code(h.name)} (${code(h.ref)}): ${prose(h.hit.message)}"
                },
        )
    }

    // ---- coverage -----------------------------------------------------------------------------------------------

    private fun coverage() {
        m.h2("coverage", "Coverage")
        val c = inv.coverage
        m.para(
            "Coverage: ${c.level} (${Disclaimer.share(inv)}% of code bytes analysed: ${c.codeBytesAnalysed} of ${c.codeBytesTotal} bytes). " +
                "Scan complete: ${if (inv.runInfo.scanComplete) "yes" else "no"}.",
        )
        if (c.level != CoverageLevel.FULL) {
            m.gap()
            m.para("This inventory is a lower bound.")
        }
        m.gap()
        if (c.signals.isEmpty()) {
            m.para("Signals: none.")
        } else {
            m.table(
                listOf("Signal", "Affects", "Detail"),
                c.signals.map { s -> listOf(cell(s.code), s.affects?.name ?: "note", if (s.detail.isBlank()) "" else cell(CodeMeanings.labelled(s.detail))) },
            )
        }
        m.gap()
        if (c.notAnalysed.isNotEmpty()) {
            m.para("Not analysed:")
            m.gap()
            m.bullets(c.notAnalysed.map { code(it) })
            m.gap()
        }
        m.bullets(
            CoverageNotes.protectorNames(c).map { CoverageNotes.protectedGuidance(code(it)) + "." } +
                listOfNotNull(inv.subject.sdkSubject?.let { o(CoverageNotes.SDK_IN_HOST) }) +
                listOf(o(CoverageNotes.CONSTANT_TRACKING), o(CoverageNotes.NOT_COVERED), o(CoverageNotes.OTHER_NATIVE)),
        )
        m.gap()
        if (inv.diagnostics.isEmpty()) {
            m.para("Analyzer failures: none.")
        } else {
            m.table(
                listOf("Analyzer", "Code", "Status", "Files"),
                inv.diagnostics.map { d -> listOf(cell(d.analyzer), cell(CodeMeanings.labelled(d.code)),d.status.toString(), d.affectedFiles.joinToString(", ") { cell(it) }) },
            )
        }
    }

    // ---- helpers ------------------------------------------------------------------------------------------------

    private fun table(left: String, right: String, pairs: List<Pair<String, String>>) =
        m.table(listOf(left, right), pairs.map { (k, v) -> listOf(k, v) })

    private companion object {
        const val PLATFORM_NOTE = "No PQC option for this today; tracked for crypto-agility"
        const val NONE = "None."
        const val UNKNOWN = "unknown"
    }
}
