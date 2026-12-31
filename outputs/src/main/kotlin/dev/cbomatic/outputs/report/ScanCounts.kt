package dev.cbomatic.outputs.report

import dev.cbomatic.api.Asset
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.ComponentNote
import dev.cbomatic.api.Inventory
import dev.cbomatic.api.QuantumStatus
import dev.cbomatic.api.RuleHit
import dev.cbomatic.api.Severity
import dev.cbomatic.api.Status
import dev.cbomatic.api.TopActionRef
import dev.cbomatic.api.VendorAction
import dev.cbomatic.outputs.csv.Table9Group
import dev.cbomatic.outputs.csv.Table9Rows
import java.util.Locale

/** One rule hit with what it is on: an asset (bomRef) or a component (component note). */
public data class HitLine(val ref: String, val name: String, val hit: RuleHit, val onComponent: Boolean)

/**
 * The counts of A.9 / the report summary (§8.8), computed once per Inventory.
 *
 * - Counted assets: not PROTECTOR-owned, and with a CALLED/CONFIG occurrence (or declared only, no occurrence), the
 *   same rule as the Table 9 rows.
 * - PROTECTOR-owned: every occurrence belongs to a PROTECTOR component; their hits and the notes of PROTECTOR
 *   components go to [protectorFindings] only.
 * - Severity and vendor-action counts cover the hits of counted assets and the component notes of other components.
 */
public class ScanCounts(private val inv: Inventory) {
    private val kinds: Map<String, ComponentKind> = inv.components.associate { it.ref to it.kind }
    private val names: Map<String, String> = inv.components.associate { it.ref to it.name }
    private val assetNames: Map<String, String> = inv.assets.associate { it.bomRef to it.name }

    /** True when every occurrence of [a] is owned by a PROTECTOR component. */
    public fun protectorOwned(a: Asset): Boolean = a.occurrences.isNotEmpty() && a.occurrences.all { kinds[it.componentRef] == ComponentKind.PROTECTOR }

    private fun protectorNote(n: ComponentNote): Boolean = kinds[n.componentRef] == ComponentKind.PROTECTOR

    /** Every asset, for what is said about the file as a whole. */
    internal val all: List<Asset> get() = inv.assets

    /** Assets that count, in Inventory order (bomRef). */
    public val counted: List<Asset> = inv.assets.filter { !protectorOwned(it) && Table9Rows.listed(it) }

    /** CAPABILITY-only assets outside PROTECTOR code (the "Library capabilities" section). */
    public val capabilities: List<Asset> = inv.assets.filter { !protectorOwned(it) && !Table9Rows.listed(it) }

    /** PROTECTOR-owned assets. */
    public val protectorAssets: List<Asset> = inv.assets.filter { protectorOwned(it) }

    /** Component notes outside PROTECTOR components. */
    public val notes: List<ComponentNote> = inv.componentNotes.filter { !protectorNote(it) }

    /** Hits on PROTECTOR-owned assets and notes of PROTECTOR components. */
    public val protectorHits: List<HitLine> =
        protectorAssets.flatMap { a -> a.ruleHits.map { HitLine(a.bomRef, a.name, it, false) } } +
            inv.componentNotes.filter { protectorNote(it) }.map { HitLine(it.componentRef, componentName(it.componentRef), it.hit, true) }

    /** Hits that count: on counted assets, plus the component notes of non-PROTECTOR components; sorted for display. */
    public val hits: List<HitLine> = (
        counted.flatMap { a -> a.ruleHits.map { HitLine(a.bomRef, a.name, it, false) } } +
            notes.map { HitLine(it.componentRef, componentName(it.componentRef), it.hit, true) }
        ).sortedWith(HIT_ORDER)

    public val byStatus: Map<Status, Int> = Status.entries.associateWith { s -> counted.count { it.status == s } }

    /** A.9 key order: QUANTUM_VULNERABLE, QUANTUM_RESISTANT, PQC, HYBRID, UNKNOWN. */
    public val byQuantumStatus: Map<QuantumStatus, Int> = QUANTUM_ORDER.associateWith { q -> counted.count { it.quantumStatus == q } }

    public val bySeverity: Map<Severity, Int> = Severity.entries.associateWith { s -> hits.count { it.hit.severity == s } }

    public val byVendorAction: Map<VendorAction, Int> = VendorAction.entries.associateWith { v -> hits.count { VendorAction.of(it.hit) == v } }

    public val byGroup: Map<Table9Group, Int> = Table9Group.entries.associateWith { g -> counted.count { Table9Rows.groupOf(it) == g } }

    /** Number of PROTECTOR findings (A.9 `protectorFindings`). */
    public val protectorFindings: Int get() = protectorHits.size

    /** The first five top actions on counted assets (§7.1 order kept from the policy engine). */
    public fun topActions(all: List<TopActionRef>): List<TopActionRef> {
        val keep = counted.map { it.bomRef }.toSet()
        return all.filter { it.bomRef in keep }.take(TOP)
    }

    /** Display name of an asset or component ref; the ref itself when unknown. */
    public fun nameOf(ref: String): String = assetNames[ref] ?: componentName(ref)

    private fun componentName(ref: String): String = names[ref] ?: ref

    public companion object {
        public const val TOP: Int = 5
        public val QUANTUM_ORDER: List<QuantumStatus> =
            listOf(QuantumStatus.QUANTUM_VULNERABLE, QuantumStatus.QUANTUM_RESISTANT, QuantumStatus.PQC, QuantumStatus.HYBRID, QuantumStatus.UNKNOWN)

        /** Severity, then name (lower-case, `Locale.ROOT`), then ref, then rule ID. */
        public val HIT_ORDER: Comparator<HitLine> = compareBy<HitLine> { it.hit.severity.ordinal }
            .thenBy { it.name.lowercase(Locale.ROOT) }.thenBy { it.ref }.thenBy { it.hit.ruleId }
    }
}
