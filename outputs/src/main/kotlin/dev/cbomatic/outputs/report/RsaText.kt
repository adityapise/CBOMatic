package dev.cbomatic.outputs.report

import dev.cbomatic.api.Asset
import dev.cbomatic.api.AssetType
import dev.cbomatic.api.RsaToday
import dev.cbomatic.api.Status
import dev.cbomatic.outputs.csv.OutputContext
import dev.cbomatic.outputs.csv.Table9Rows
import dev.cbomatic.outputs.sanitise.Sanitiser

/** F02b: the RSA sentences that stand beside the reports and the bank forms. The values come from the policy engine. */
internal object RsaText {
    /** The keys of `counts.rsaToday`; both kinds of "not determined" are one count. */
    fun counts(c: ScanCounts): Map<String, Int> {
        fun of(vararg values: RsaToday) = c.counted.count { it.rsaToday in values }
        return linkedMapOf(
            RsaToday.WEAK_TODAY.name to of(RsaToday.WEAK_TODAY),
            RsaToday.WEAK_ONLY_STORED.name to of(RsaToday.WEAK_ONLY_STORED),
            RsaToday.CHECK.name to of(RsaToday.CHECK),
            "NOT_DETERMINED" to of(RsaToday.NO_KEY_SIZE, RsaToday.NO_USE),
            RsaToday.FINE_TODAY.name to of(RsaToday.FINE_TODAY),
        )
    }

    /** The count sentence; null when the scan lists no RSA, so that zeros never read as "no RSA here". */
    fun sentence(c: ScanCounts): String? {
        val apart = c.protectorAssets.count { it.rsaToday != null && it.rsaToday != RsaToday.FINE_TODAY }
        val apartFine = c.protectorAssets.count { it.rsaToday == RsaToday.FINE_TODAY }
        if (apart + apartFine == 0 && c.counted.none { it.rsaToday != null }) return null
        val n = counts(c).values.toList()
        return "RSA in this file: ${n[0]} weak today, ${n[1]} weak but only stored in bundled code, ${n[2]} to check, " +
            "${n[3]} not determined, ${n[4]} fine today. 'Fine today' means RSA of 2048 bits or more where no rule found " +
            "a weak padding or hash in use. A key size alone does not show the padding. A certificate's own SHA-1 or MD5 " +
            "self-signature does not count: nothing relies on it. Such RSA needs a migration plan, not an urgent fix." +
            (if (apart > 0) " Not counted above: RSA entries in protector code that are weak, to check or not determined: $apart." else "") +
            if (apartFine > 0) " Not counted above: RSA entries in protector code that are fine today: $apartFine." else ""
    }

    /**
     * The entries with a check rule, one name for each. An algorithm name that stands twice in [assets] gets the reason
     * in plain words, and the bomRef where two are still equal.
     */
    fun openNames(assets: List<Asset>): List<String> {
        val shared = assets.filter { it.type == AssetType.ALGORITHM }.groupingBy { Sanitiser.cap(it.name) }.eachCount()
        val labels = assets.mapNotNull { a ->
            val reasons = a.ruleHits.filter { it.ruleId.startsWith(RsaToday.CHECK_RULE_PREFIX) }
                .map { CHECK_REASONS[it.ruleId] ?: "rule ${it.ruleId}" }.distinct().sorted()
            if (reasons.isEmpty()) return@mapNotNull null
            val name = Sanitiser.cap(a.name)
            a to if ((shared[name] ?: 0) > 1) "$name (${reasons.joinToString(", ")})" else name
        }
        val equal = labels.groupingBy { it.second }.eachCount()
        return labels.map { (a, label) ->
            val ref = if ((equal[label] ?: 0) > 1) " [${Sanitiser.cap(a.bomRef)}]" else ""
            label + ref + if (a.status == Status.WEAK_NOW) " (other places)" else ""
        }.sorted()
    }

    /** [openNames] as a sentence, so that a form without findings still says which ones; null when there are none. */
    fun toCheck(assets: List<Asset>): String? {
        val names = openNames(assets)
        if (names.isEmpty()) return null
        val more = if (names.size > MAX_NAMES) "; (+${names.size - MAX_NAMES} more)" else ""
        return "To check, not proven weak and not proven safe (a raw RSA call, or more than one possible key size): " +
            "${names.take(MAX_NAMES).joinToString("; ")}$more."
    }

    /** The value in the RSA table of `submission.html`; WEAK TODAY says why. */
    fun today(a: Asset): String {
        val value = a.rsaToday ?: return ""
        if (value != RsaToday.WEAK_TODAY) return value.text
        val other = a.ruleHits.map { it.ruleId }.filterNot { it.startsWith("QV-") || it.startsWith(RsaToday.CHECK_RULE_PREFIX) || it in RsaToday.FILE_RULES }
        val named = other.filter { it.startsWith("WEAK-") }.ifEmpty { other }
        val reasons = named.map { WEAK_REASONS[it] ?: "rule $it" }.distinct().sorted()
        return value.text + if (reasons.isEmpty()) "" else ": " + reasons.joinToString("; ")
    }

    /** Notice rows below the algorithm table and the Appendix-T form. */
    fun notices(ctx: OutputContext): List<List<String>> {
        val c = ScanCounts(ctx.inventory)
        val listed = ctx.inventory.assets.filter { Table9Rows.listed(it) }
        return listOfNotNull(sentence(c), toCheck(listed)).map { listOf("# $it") }
    }

    private const val MAX_NAMES = 10
    private val CHECK_REASONS = mapOf("CHECK-RSA-RAW" to "raw call", "CHECK-RSA-SIZE" to "key size")
    private val WEAK_REASONS = mapOf(
        "WEAK-RSA-LT2048" to "key below 2048 bits",
        "WEAK-RSA-PKCS1V15-ENC" to "PKCS#1 v1.5 encryption",
        "WEAK-RSA-RAW" to "encryption without padding",
        "WEAK-MD5-SIG" to "MD5 in the signature",
        "WEAK-SHA1-SIG" to "SHA-1 in the signature",
    )
}
