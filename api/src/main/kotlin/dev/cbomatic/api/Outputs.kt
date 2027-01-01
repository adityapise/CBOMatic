package dev.cbomatic.api

import java.io.OutputStream
import java.time.Instant
import java.time.LocalDate
import java.util.SortedMap

/**
 * Report group of a rule hit (§7.1 "Report group / `[CBOMatic] Vendor action`"); [label] is the fixed text used in
 * `findings.csv`, `summary.json` (`byVendorAction`) and the report.
 */
public enum class VendorAction(public val label: String) {
    FIX_BEFORE_RELEASE("Fix before release"),
    PLAN("Plan (dated)"),
    PLATFORM("Depends on Android/Play"),
    LIBRARY_OWNER("Depends on a library owner"),
    INFORMATION("Information"),
    ;

    public companion object {
        /** `vendor-now` is "Fix before release" for CRITICAL/HIGH, else "Plan (dated)" (§7.1). */
        public fun of(hit: RuleHit): VendorAction = when (hit.actionOwner) {
            ActionOwner.VENDOR_NOW -> if (hit.severity == Severity.CRITICAL || hit.severity == Severity.HIGH) FIX_BEFORE_RELEASE else PLAN
            ActionOwner.VENDOR_PLAN -> PLAN
            ActionOwner.PLATFORM -> PLATFORM
            ActionOwner.LIBRARY_OWNER -> LIBRARY_OWNER
            ActionOwner.NONE -> INFORMATION
        }
    }
}

/** One top action (§7.1 order, computed by the policy engine): the hit and the asset it is on. */
public data class TopActionRef(val bomRef: String, val hit: RuleHit)

/**
 * One dated-deadline line of a rule that hit (§7.2 `deadlines`, or the older `deadline`); years, "after 2030" = from
 * 2031-01-01. No date at all means that none could be determined; [appliesTo] then says why.
 */
public data class RuleDeadline(
    val ruleId: String,
    val deprecatedAfter: Int?,
    val disallowedAfter: Int?,
    val jurisdiction: String?,
    /** What the dates are for; null for the older `deadline`, which is for every asset of the rule. */
    val appliesTo: String? = null,
    val deprecatedNow: Boolean = false,
    val disallowedNow: Boolean = false,
    /** The bomRef of the asset, or the ref of the component, whose hit gives this line. */
    val ref: String,
)

/** Run facts the writers need besides the [Inventory] (P19a). Built by the engine's pipeline tail. */
public data class OutputRequest(
    /** `--format` tokens (A.6) after alias resolution; null = every format. `READ-ME-FIRST.txt` is always written. */
    val formats: Set<String>? = null,
    /** `--reproducible`: no timestamp, no durations, fixed disclaimer date (§8.10). */
    val reproducible: Boolean = false,
    /** Run start from `RunClock` (default mode only). */
    val timestamp: Instant? = null,
    /** Run date for the disclaimer (default mode only). */
    val runDate: LocalDate? = null,
    /** App label from the manifest. */
    val appLabel: String? = null,
    /** `--force-anomalous` was needed. */
    val anomalousInput: Boolean = false,
    /** Supplement bomRefs that matched no asset (`CBM-W006`), sorted. */
    val orphanedSupplementRefs: List<String> = emptyList(),
    /** Every actionable hit in §7.1 order; writers take the first five they show. */
    val topActions: List<TopActionRef> = emptyList(),
    /** Deadline lines of the hits, one per asset or component: by rule ID, then in the order of the rule pack, then by ref. */
    val deadlines: List<RuleDeadline> = emptyList(),
    /** Signing block entries with an unknown ID, sorted by location, then detail (§5.4). */
    val unknownSigningBlocks: List<UnknownSigningBlock> = emptyList(),
    /**
     * Durations in ms (`total`, `ingest`, `analyzers`, `writers`), asked for when `summary.json` is written so that
     * the writers' own time is included; null with [reproducible].
     */
    val durationsMs: (() -> SortedMap<String, Long>)? = null,
)

/**
 * Keys of `RunInfo.effectiveOptions` that the writers read (P20). The CLI stores the product values already resolved
 * by precedence CLI flag > supplement `product:` > default (§8.5); being in the effective options, they feed the
 * `--reproducible` serial number (§8.10, P18 open point).
 */
public object ProductOptionKeys {
    /** `--supplier` / `--vendor` or `product.supplier`: CycloneDX `metadata.supplier`, Table 8 "Vendor & Origin". */
    public const val SUPPLIER: String = "supplier"

    /** `--author` or `product.author`: CycloneDX `metadata.authors`, SBI "Author of CBOM data". */
    public const val AUTHOR: String = "author"
    public const val ORIGIN: String = "origin"
    public const val LICENSE: String = "license"

    /** `--subject-name` or `product.name`: Table 8 "Model Name". */
    public const val PRODUCT_NAME: String = "product-name"

    /** `--subject-version` or `product.version`: Table 8 "Version". */
    public const val PRODUCT_VERSION: String = "product-version"
    public const val APP_SIGNING_CERT: String = "app-signing-cert-sha256"

    /** `--submission-columns table9|full` (cut item 15). */
    public const val SUBMISSION_COLUMNS: String = "submission-columns"

    /** `--appendix-t summary|per-asset`. */
    public const val APPENDIX_T: String = "appendix-t"
}

/** All built-in writers of one scan, found with `ServiceLoader` by the engine (it never depends on `:outputs`, §4.1). */
public interface OutputSuite {
    /** Every path (relative, `/`-separated) this suite may write; the parent fallback deletes them first (A.5). */
    public val ownedFiles: List<String>

    /**
     * Renders the selected files; [sink] receives each path, `READ-ME-FIRST.txt` last, and the function that writes the
     * file's bytes to a stream piece by piece. [sink] calls that function before it returns.
     */
    public fun write(inv: Inventory, request: OutputRequest, sink: (String, (OutputStream) -> Unit) -> Unit)

    /** The stdout result line up to the coverage (A.10); the CLI knows the final exit and appends it and the path. */
    public fun resultLine(inv: Inventory): String
}
