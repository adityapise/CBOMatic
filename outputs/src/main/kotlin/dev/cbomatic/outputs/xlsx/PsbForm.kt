package dev.cbomatic.outputs.xlsx

import dev.cbomatic.api.ActionOwner
import dev.cbomatic.api.AlgorithmProps
import dev.cbomatic.api.Asset
import dev.cbomatic.api.Component
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.CoverageNotes
import dev.cbomatic.api.KeyProps
import dev.cbomatic.api.KeyTemplateProps
import dev.cbomatic.api.RuleHit
import dev.cbomatic.api.SecretKeyProps
import dev.cbomatic.outputs.csv.CsvLayout
import dev.cbomatic.outputs.csv.OutputContext
import dev.cbomatic.outputs.csv.Table9Group
import dev.cbomatic.outputs.csv.Table9Rows
import dev.cbomatic.outputs.sanitise.Sanitiser
import java.util.Locale
import java.util.TreeSet

/**
 * The per-component self-declaration of Punjab & Sind Bank (field names in the layout file). The scan fills the name,
 * version, component type, crypto assets, key length and scan date; "Compliance status" counts the rule findings and
 * those that need action and is never a verdict; every other field is the vendor's.
 */
internal object PsbForm {
    const val DECLARE: String = "Vendor to declare"
    const val CONFIRM: String = "Vendor to confirm"
    private const val DECLARED = "(declared)"
    private const val NO_STRENGTH = "Not determined; $CONFIRM"
    private const val OWN_SHEETS = "Certificates and protocols: see their own sheets"
    private const val PROTECTOR_REST = "Anything else in the protector: $DECLARE"
    private const val STRINGS_ONLY = "native code is searched for strings only"
    private const val UNATTRIBUTED = "Not attributed to a component"
    private const val LISTED = 100
    private const val BITS_PER_BYTE = 8

    /** What the assets of one component add up to. */
    private class Use {
        val names = TreeSet(ORDER)
        val strengths = TreeSet(ORDER)
        var findings = 0
        var toAct = 0
        var ownSheets = false

        fun count(hits: List<RuleHit>) {
            findings += hits.size
            toAct += hits.count { it.actionOwner != ActionOwner.NONE }
        }
    }

    private val ORDER = compareBy<String> { it.lowercase(Locale.ROOT) }.thenBy { it }

    fun header(ctx: OutputContext): List<String> = ctx.layout.psbDeclaration.fields + CsvLayout.COVERAGE

    /** The rows before the disclaimer: what this is and where the fields come from. */
    fun notice(ctx: OutputContext): List<List<String>> = listOfNotNull(
        "# Draft for the vendor to complete: replace every \"$DECLARE\" and \"$CONFIRM\" before you send it. " +
            "Fields: ${ctx.layout.psbDeclaration.source}",
        "# Rule findings ${checks(ctx)}, " +
            "not a statement of compliance with CERT-In, RBI or any standard.",
        "# ${CoverageNotes.OTHER_NATIVE}".takeIf { hasNativeCode(ctx) },
    ).map { listOf(it) }

    private fun checks(ctx: OutputContext): String {
        val pack = ctx.inventory.toolInfo.rulePack
        return if (pack.custom) "come from a custom rule pack" else "are CBOMatic's own checks (rule pack ${Sanitiser.cap(pack.version)})"
    }

    /** A component of a `.so` file: its own, or a known library that was found in one (`name (libx.so)`). */
    private fun isNative(c: Component): Boolean = c.kind == ComponentKind.NATIVE_LIB || c.ecosystem == "native" || c.name.endsWith(".so)")

    private fun hasNativeCode(ctx: OutputContext): Boolean = ctx.inventory.components.any { isNative(it) } ||
        ctx.inventory.assets.any { a -> a.occurrences.any { it.loc.file.endsWith(".so") } }

    fun data(ctx: OutputContext, rows: Table9Rows): List<List<String>> {
        val components = ctx.inventory.components.sortedWith(compareBy<Component> { it.kind.ordinal }.thenBy { it.name }.thenBy { it.ref })
        val known = components.map { it.ref }.toSet()
        val app = components.firstOrNull { it.kind == ComponentKind.APP || it.kind == ComponentKind.SDK_UNDER_ANALYSIS }?.ref ?: ""
        val uses = HashMap<String, Use>()
        // The rows of the components that [refs] name; a ref of no listed component is the application's.
        fun usesOf(refs: List<String>): List<Use> =
            refs.map { if (it in known) it else app }.distinct().ifEmpty { listOf(app) }.map { uses.getOrPut(it) { Use() } }
        for (group in Table9Group.entries) {
            for (row in rows.sequence(group)) {
                val strength = strength(row.asset, row.name)
                    ?: if (group == Table9Group.ALGORITHMS || group == Table9Group.KEYS) "${row.name}: not determined" else null
                for (use in usesOf(rows.ownerRefs(row.asset))) {
                    use.names += row.name
                    strength?.let { use.strengths += it }
                    if (group == Table9Group.PROTOCOLS || group == Table9Group.CERTIFICATES) use.ownSheets = true
                }
            }
        }
        // Findings are counted as findings.csv lists them: assets without a Table 9 row, component notes and unknown
        // signing blocks too.
        for (asset in ctx.inventory.assets) {
            val owners = rows.ownerRefs(asset)
            usesOf(owners)
            for (hit in asset.ruleHits) {
                usesOf(if (hit.places.isEmpty()) owners else hit.places.map { it.componentRef }.distinct()).forEach { it.count(listOf(hit)) }
            }
        }
        for (note in ctx.inventory.componentNotes) usesOf(listOf(note.componentRef)).forEach { it.count(listOf(note.hit)) }
        if (ctx.unknownSigningBlocks.isNotEmpty()) usesOf(emptyList()).forEach { it.findings += ctx.unknownSigningBlocks.size }
        val data = components.map { row(ctx, rows, it, uses[it.ref] ?: Use()) }
        val rest = uses[""] ?: return data
        return data + listOf(row(ctx, rows, null, rest))
    }

    private fun strength(a: Asset, name: String): String? = when (val p = a.props) {
        is KeyProps -> p.size?.let { "$name: $it bits" }
        is SecretKeyProps -> "$name: ${p.secret.length * BITS_PER_BYTE} bits"
        is KeyTemplateProps -> p.size?.let { "$name: $it bits" }
        is AlgorithmProps -> p.classicalLevel?.let { "$name: classical security $it bits" }
        else -> null
    }

    /** One row; [c] is null for assets of no listed component. */
    private fun row(ctx: OutputContext, rows: Table9Rows, c: Component?, use: Use): List<String> {
        val inv = ctx.inventory
        // The library that was scanned takes the vendor's declarations, as the app does in an app scan.
        val app = c?.kind == ComponentKind.APP || ctx.words.library && c?.kind == ComponentKind.SDK_UNDER_ANALYSIS
        val name = when {
            c == null -> UNATTRIBUTED
            app -> declared(ctx.product.name) ?: Sanitiser.cap(ctx.appLabel ?: c.name)
            else -> Sanitiser.cap(c.name)
        }
        val version = (if (app) declared(ctx.product.version) else null)
            ?: c?.version?.takeIf { it.isNotBlank() }?.let { Sanitiser.cap(it) }
            ?: if (app) scanVersion(ctx) ?: versionTextInCode(ctx) else null
        val supplier = if (app) declared(ctx.product.supplier) else null
        val protector = c?.kind == ComponentKind.PROTECTOR
        // A protector hides its own cryptography, so what was found is never the whole answer.
        fun found(values: Set<String>, none: String): String {
            if (values.isEmpty()) return if (protector) DECLARE else none
            val list = listed(values, inv.coverage.level.name)
            // First, so that the cell limit of Excel cannot cut it off.
            return if (protector) "$PROTECTOR_REST; $list" else list
        }
        val assets = found(
            use.names,
            "None found by this scan (coverage: ${inv.coverage.level}; native libraries: strings only); $CONFIRM",
        )
        val strength = found(use.strengths, NO_STRENGTH) + if (use.ownSheets) "; $OWN_SHEETS" else ""
        val date = ctx.runDate?.takeUnless { ctx.reproducible } ?: inv.runInfo.asOf
        return listOf(
            name,
            if (version == null && supplier == null) DECLARE else "${version ?: DECLARE}; supplier: ${supplier ?: DECLARE}",
            type(c?.kind, ctx.words.library),
            DECLARE,
            (if (app) declared(ctx.product.license) else null) ?: DECLARE,
            DECLARE,
            assets,
            strength,
            DECLARE,
            status(use, c != null && isNative(c)),
            "$date (scan date); $CONFIRM",
            DECLARE,
            DECLARE,
            rows.coverage,
        )
    }

    /** A zero never stands alone: it would read as a clean result. */
    private fun status(use: Use, native: Boolean): String {
        if (use.findings == 0) {
            val none = if (native) "Not assessed: $STRINGS_ONLY" else "No rule findings in what was scanned"
            return "$none; $CONFIRM"
        }
        val findings = "${use.findings} rule ${if (use.findings == 1) "finding" else "findings"}"
        val counted = "$findings, ${use.toAct} ${if (use.toAct == 1) "needs" else "need"} action"
        return if (native) "$counted; $STRINGS_ONLY; $CONFIRM" else "$counted; $CONFIRM"
    }

    /** The count and the coverage come first: a list alone would read as complete. */
    private fun listed(values: Set<String>, level: String): String {
        val start = "${values.size} found by this scan (coverage: $level)"
        val shown = values.take(LISTED).joinToString("; ")
        if (values.size <= LISTED) return "$start: $shown"
        val sheets = Table9Group.entries.joinToString(", ") { it.layoutName }
        return "$start, first $LISTED: $shown; … (see the sheets $sheets)"
    }

    private fun declared(v: String?): String? = v?.takeIf { it.isNotBlank() }?.let { "${Sanitiser.cap(it)} $DECLARED" }

    /** A library without a version: the text found in its code is offered, as in Table 8, never claimed. */
    private fun versionTextInCode(ctx: OutputContext): String? =
        ctx.inventory.subject.library?.codeVersion?.let { "$DECLARE (version text in the code: ${Sanitiser.cap(it)})" }

    private fun scanVersion(ctx: OutputContext): String? {
        val s = ctx.inventory.subject
        val code = s.versionCode?.let { "($it)" }
        return listOfNotNull(s.versionName?.takeIf { it.isNotBlank() }?.let { Sanitiser.cap(it) }, code).joinToString(" ").ifEmpty { null }
    }

    private fun type(kind: ComponentKind?, library: Boolean): String = when (kind) {
        ComponentKind.APP -> "application"
        ComponentKind.SDK_UNDER_ANALYSIS -> if (library) "Library (SDK)" else "library (SDK under analysis)"
        ComponentKind.LIBRARY -> "library"
        ComponentKind.NATIVE_LIB -> "library (native)"
        ComponentKind.PROTECTOR -> "library (app protector)"
        ComponentKind.PLATFORM -> "platform"
        ComponentKind.DYNAMIC_LOAD_CANDIDATE -> "code loaded at runtime (candidate)"
        ComponentKind.UNATTRIBUTED -> "code not attributed to a library"
        null -> DECLARE
    }
}
