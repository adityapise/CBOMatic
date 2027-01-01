package dev.cbomatic.engine.policy

import dev.cbomatic.api.AlgorithmProps
import dev.cbomatic.api.AssetType
import dev.cbomatic.api.IdentityKeys
import dev.cbomatic.api.RsaToday
import dev.cbomatic.api.Status
import dev.cbomatic.api.Taxonomy
import dev.cbomatic.api.Usage
import dev.cbomatic.engine.merge.MergedAsset
import dev.cbomatic.engine.merge.RsaProof

/**
 * F02b: what RSA means today for one asset, first match wins. "Fine" needs a proven size of 2048 bits or more in every
 * possibility; anything less is weak, to check or not determined.
 */
internal object RsaTodayOf {
    private const val ACCEPTED_BITS = 2048
    private const val WEAK_KEY_RULE = "WEAK-RSA-LT2048"
    private const val UNREAD = "unknown"

    /** [rules] are the rules that hit [a]. */
    fun of(a: MergedAsset, rules: List<Rule>): RsaToday? {
        val p = a.props as? AlgorithmProps ?: return null
        if (a.type != AssetType.ALGORITHM || p.taxonomy != Taxonomy.RSA) return null
        if (a.occurrences.isNotEmpty() && a.occurrences.all { it.usage == Usage.CAPABILITY }) return null
        val weak = rules.filter { it.status == Status.WEAK_NOW && it.id !in RsaToday.FILE_RULES }
        if (weak.isNotEmpty()) {
            val keyOnly = weak.all { it.id == WEAK_KEY_RULE }
            return if (keyOnly && a.rsaOnlyStored) RsaToday.WEAK_ONLY_STORED else RsaToday.WEAK_TODAY
        }
        if (rules.any { it.id.startsWith(RsaToday.CHECK_RULE_PREFIX) }) return RsaToday.CHECK
        // A readable short size without a rule (a custom or excepted rule) is still not fine.
        val sizes = p.properties[IdentityKeys.KEY_SIZES]?.split(',')?.map { it.toIntOrNull() } ?: listOf(p.keySize)
        if (sizes.any { it != null && it < ACCEPTED_BITS }) return RsaToday.CHECK
        // So is a proven PKCS#1 v1.5 encryption without a rule (F02k).
        if (a.proofs[RsaProof.ENCRYPT] != null) return RsaToday.CHECK
        // Use before size: an RSA cipher has a size only where its key is in the app file (F02c), and a confirmed 2048 bits says nothing about a weak padding.
        if (a.proofs[RsaProof.USE_OPEN] != null) return RsaToday.NO_USE
        return if (sizeRead(p)) RsaToday.FINE_TODAY else RsaToday.NO_KEY_SIZE
    }

    /** True when at least one size the code can set was read. */
    fun someSizeRead(p: AlgorithmProps): Boolean =
        p.properties[IdentityKeys.KEY_SIZES]?.split(',')?.any { it != UNREAD } ?: (p.keySize != null)

    /** True when every size the code can set was read. */
    fun sizeRead(p: AlgorithmProps): Boolean = p.properties[IdentityKeys.KEY_SIZES]?.split(',')?.none { it == UNREAD } ?: (p.keySize != null)
}
