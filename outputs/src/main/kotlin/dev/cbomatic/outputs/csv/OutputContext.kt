package dev.cbomatic.outputs.csv

import dev.cbomatic.api.InputKind
import dev.cbomatic.api.Inventory
import dev.cbomatic.api.RuleDeadline
import dev.cbomatic.api.SigningNotes
import dev.cbomatic.api.TopActionRef
import dev.cbomatic.api.UnknownSigningBlock
import java.time.Instant
import java.time.LocalDate

/** `--submission-columns`: Table 9 columns only, or with the A.7 `[CBOMatic]` status columns (cut item 15). */
public enum class SubmissionColumns { TABLE9, FULL }

/** `--appendix-t`: one summary block (default) or the block repeated per asset (cut item 1). */
public enum class AppendixTMode { SUMMARY, PER_ASSET }

/**
 * Product fields given by the vendor, already resolved by precedence CLI flag > supplement `product:` (§8.5). Each
 * non-null value is printed with source `declared`.
 */
public data class ProductDeclarations(
    val name: String? = null,
    val version: String? = null,
    val supplier: String? = null,
    val origin: String? = null,
    val license: String? = null,
    val author: String? = null,
    val appSigningCertSha256: String? = null,
)

/**
 * Everything a writer needs besides the [Inventory]: facts the Inventory does not carry (the app label), vendor
 * declarations, the run date for the disclaimer and the output options.
 */
public data class OutputContext(
    val inventory: Inventory,
    /** App label from the manifest (§8.5 Model Name; the List column shows it for APP). */
    val appLabel: String? = null,
    val product: ProductDeclarations = ProductDeclarations(),
    /** Local run date from `RunClock`; ignored with [reproducible] (the disclaimer then says "reproducible build"). */
    val runDate: LocalDate? = null,
    val reproducible: Boolean = false,
    val submissionColumns: SubmissionColumns = SubmissionColumns.TABLE9,
    val appendixT: AppendixTMode = AppendixTMode.SUMMARY,
    val layout: CsvLayout = CsvLayout.DEFAULT,
    /** Run start from `RunClock` for CycloneDX `metadata.timestamp`; omitted with [reproducible] or when null (§8.10). */
    val timestamp: Instant? = null,
    /** `--force-anomalous`: writes `cbomatic:anomalousInput=true` into CycloneDX `metadata.properties` (§8.2). */
    val anomalousInput: Boolean = false,
    /** Every actionable hit in §7.1 order (policy engine); the report and `summary.json` show the first five (P19a). */
    val topActions: List<TopActionRef> = emptyList(),
    /** Deadlines of the rules that hit (report "Dated deadlines"). */
    val deadlines: List<RuleDeadline> = emptyList(),
    /** Supplement bomRefs that matched no asset (`CBM-W006`; READ-ME-FIRST "orphaned supplement entries"). */
    val orphanedSupplementRefs: List<String> = emptyList(),
    /** Signing block entries with an unknown ID (§5.4): INFO lines of the report and `findings.csv`. */
    val unknownSigningBlocks: List<UnknownSigningBlock> = emptyList(),
) {
    /** "app" or "library". */
    public val words: Words get() = Words.of(inventory)

    /** The cell texts for values that cannot be observed. */
    public val fallback: Fallback get() = Fallback.of(words)

    /**
     * AAB input only (§5.4): the app-signing certificate status and the Play App Signing sentence; null for other
     * input. The SHA-256 is an input-derived value: pass it through the target's escaping ([escape]).
     */
    public fun aabAppSigning(escape: (String) -> String): String? {
        val subject = inventory.subject
        if (subject.kind != InputKind.AAB) return null
        val sha = subject.provenance.appSigningCertSha256 ?: product.appSigningCertSha256
        val status = if (sha != null) "SHA-256 ${escape(sha)} (declared)" else APP_SIGNING_UNKNOWN
        return "$status. ${SigningNotes.AAB_PQ}"
    }

    private companion object {
        const val APP_SIGNING_UNKNOWN = "not in the bundle; declare it with --app-signing-cert-sha256 or in the supplement file"
    }
}
