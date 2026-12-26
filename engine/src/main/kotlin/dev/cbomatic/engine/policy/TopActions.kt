package dev.cbomatic.engine.policy

import dev.cbomatic.api.ActionOwner
import dev.cbomatic.api.AlgorithmProps
import dev.cbomatic.api.Asset
import dev.cbomatic.api.ComponentNote
import dev.cbomatic.api.Hndl
import dev.cbomatic.api.ProtocolProps
import dev.cbomatic.api.RuleHit
import dev.cbomatic.api.Severity

/** One rule hit on one asset, for the report's "Top 5 actions" (§7.1, A.10). */
public data class TopAction(val bomRef: String, val name: String, val hndl: Hndl, val hit: RuleHit)

/**
 * Top-action order (§7.1): severity, then hndlExposure, then asset name. The hndlExposure ranking is its own
 * comparator ([byHndl]) so that cut item 10 can drop it without touching the rest.
 */
public object TopActions {
    public val bySeverity: Comparator<TopAction> = compareBy { it.hit.severity }

    /** hndlExposure: yes before unknown before no. */
    public val byHndl: Comparator<TopAction> = compareBy {
        when (it.hndl) {
            Hndl.YES -> 0
            Hndl.UNKNOWN -> 1
            Hndl.NO -> 2
        }
    }

    public val byName: Comparator<TopAction> = compareBy<TopAction> { it.name }.thenBy { it.bomRef }.thenBy { it.hit.ruleId }

    public val order: Comparator<TopAction> = bySeverity.then(byHndl).then(byName)

    /** Every hit with an action owner other than `none`, in [order]; the report takes the first five. */
    public fun of(assets: List<Asset>): List<TopAction> = assets.flatMap { a ->
        a.ruleHits.filter { it.actionOwner != ActionOwner.NONE }.map { TopAction(a.bomRef, a.bomRef.split(':')[1], hndl(a), it) }
    }.sortedWith(order)

    private fun hndl(a: Asset): Hndl = when (val p = a.props) {
        is AlgorithmProps -> p.hndl
        is ProtocolProps -> Hndl.YES
        else -> Hndl.UNKNOWN
    }
}

/**
 * Severities that `--fail-on` counts (§7.1, A.6), for the exit decision of P03b: every asset rule hit and every
 * component note. Inherited statuses add no hit, so they never count.
 */
public object FailOnSeverities {
    public fun of(assets: List<Asset>, notes: List<ComponentNote>): List<Severity> =
        assets.flatMap { a -> a.ruleHits.map { it.severity } } + notes.map { it.hit.severity }
}
