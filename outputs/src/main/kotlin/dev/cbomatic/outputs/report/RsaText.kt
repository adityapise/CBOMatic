package dev.cbomatic.outputs.report

import dev.cbomatic.api.AlgorithmProps
import dev.cbomatic.api.Asset
import dev.cbomatic.api.AssetType
import dev.cbomatic.api.KeyProps
import dev.cbomatic.api.RelationKind
import dev.cbomatic.api.RsaToday
import dev.cbomatic.api.Status
import dev.cbomatic.api.Taxonomy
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

    /**
     * F02m: the listed private keys inside the file, with the RSA-or-not of their algorithm entries. The fact is the one
     * on the key asset, which `FIND-PRIVKEY-SHIPPED` matches, so a rule pack without that finding says the same.
     */
    private fun privateKeys(assets: List<Asset>): List<Pair<Asset, List<AlgorithmProps>>> {
        val byRef = assets.associateBy { it.bomRef }
        return assets.filter { (it.props as? KeyProps)?.privateKeyShipped == true && Table9Rows.listed(it) }.map { a ->
            a to a.relations[RelationKind.ALGORITHM].orEmpty().mapNotNull { byRef[it]?.props as? AlgorithmProps }
        }
    }

    private fun rsaKeys(assets: List<Asset>) = privateKeys(assets).filter { (_, algs) -> algs.any { it.taxonomy == Taxonomy.RSA } }

    /**
     * An encrypted key or an unknown OID: nothing says that it is not RSA. One such entry is enough: keys without a
     * public hash share one key asset, so an unknown key can stand beside a known one.
     */
    private fun unknownKeys(assets: List<Asset>) =
        privateKeys(assets).filter { (_, algs) -> algs.isEmpty() || algs.any { it.taxonomy == Taxonomy.OTHER } }

    /** F02m: the words for the row of each such key, by bomRef. A row that holds a sure RSA key says so. */
    fun keyWarnings(assets: List<Asset>): Map<String, String> =
        unknownKeys(assets).associate { it.first.bomRef to MAYBE_RSA_WARNING } + rsaKeys(assets).associate { it.first.bomRef to KEY_WARNING }

    /**
     * F02m: the sizes of the shipped RSA keys. From their algorithm entries, not from the key: keys without a public
     * hash share one key asset, which keeps only one size.
     */
    fun shippedSizes(assets: List<Asset>): Set<Int> =
        rsaKeys(assets).flatMap { (_, algs) -> algs.filter { it.taxonomy == Taxonomy.RSA }.mapNotNull { it.keySize } }.toSet()

    /** F02m: for an RSA entry of a size in [shipped], the note that such a private key is in the file. */
    fun sizeNote(a: Asset, shipped: Set<Int>): String? {
        val size = (a.props as? AlgorithmProps)?.keySize
        return SIZE_NOTE.takeIf { a.rsaToday != null && size != null && size in shipped }
    }

    /** [value] with [sizeNote] behind it. */
    fun withSizeNote(value: String, a: Asset, shipped: Set<Int>): String = listOfNotNull(value, sizeNote(a, shipped)).joinToString("; ")

    /** F02m: what stands before the count sentence; null without such a key. "At least": equal-looking keys are one asset. */
    fun shippedSentence(assets: List<Asset>): String? {
        val rsa = rsaKeys(assets).size
        val unknown = unknownKeys(assets).size
        return listOfNotNull(
            (
                "RSA private keys shipped in this file: at least $rsa. Anyone with the file can copy them, and a password " +
                    "may not protect them: remove them and replace the key pairs now."
                ).takeIf { rsa > 0 },
            (
                "Private keys of unknown type shipped in this file: at least $unknown; they may be RSA. Anyone with the file " +
                    "can copy them: remove them and replace the key pairs now."
                ).takeIf { unknown > 0 },
        ).joinToString(" ").ifEmpty { null }
    }

    /** The count sentence; null when the scan lists no RSA, so that zeros never read as "no RSA here". */
    fun sentence(c: ScanCounts): String? {
        val apart = c.protectorAssets.count { it.rsaToday != null && it.rsaToday != RsaToday.FINE_TODAY }
        val apartFine = c.protectorAssets.count { it.rsaToday == RsaToday.FINE_TODAY }
        val shipped = shippedSentence(c.all)
        if (apart + apartFine == 0 && c.counted.none { it.rsaToday != null }) return shipped
        val n = counts(c).values.toList()
        val plan = if (shipped == null) {
            "Such RSA needs a migration plan, not an urgent fix."
        } else {
            "RSA marked fine today needs a migration plan, not an urgent fix, unless its private key is in this file."
        }
        return shipped?.let { "$it " }.orEmpty() + "RSA in this file: ${n[0]} weak today, ${n[1]} weak but only stored in bundled code, ${n[2]} to check, " +
            "${n[3]} not determined, ${n[4]} fine today. 'Fine today' means RSA of 2048 bits or more where no rule found " +
            "a weak padding or hash in use. A key size alone does not show the padding. A certificate's own SHA-1 or MD5 " +
            "self-signature does not count: nothing relies on it. $plan" +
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

    /**
     * The value in the RSA table of `submission.html`; WEAK TODAY says why. A hit does not say whether its rule is a weak
     * one, so of several rules of a custom pack it is only said that one of them is the reason (F02k).
     */
    fun today(a: Asset, shipped: Set<Int> = emptySet()): String {
        val value = a.rsaToday ?: return ""
        if (value != RsaToday.WEAK_TODAY) return withSizeNote(value.text, a, shipped)
        val other = a.ruleHits.map { it.ruleId }.filterNot { it.startsWith("QV-") || it.startsWith(RsaToday.CHECK_RULE_PREFIX) || it in RsaToday.FILE_RULES }
        val named = other.filter { it.startsWith("WEAK-") }
        val custom = other.distinct().sorted()
        val reasons = when {
            named.isNotEmpty() -> named.map { WEAK_REASONS[it] ?: "rule $it" }.distinct().sorted()
            custom.size > 1 -> listOf("at least one of the rules ${custom.joinToString(", ")}")
            else -> custom.map { "rule $it" }
        }
        return withSizeNote(value.text + if (reasons.isEmpty()) "" else ": " + reasons.joinToString("; "), a, shipped)
    }

    /** Notice rows below the algorithm table and the Appendix-T form. */
    fun notices(ctx: OutputContext): List<List<String>> {
        val c = ScanCounts(ctx.inventory)
        val listed = ctx.inventory.assets.filter { Table9Rows.listed(it) }
        return listOfNotNull(sentence(c), toCheck(listed)).map { listOf("# $it") }
    }

    /** F02m: the words on the row of a shipped private RSA key, and on the algorithm row of its size. */
    private const val KEY_WARNING = "PRIVATE KEY IN THE FILE: replace it now"
    private const val MAYBE_RSA_WARNING = "PRIVATE KEY IN THE FILE, may be RSA: replace it now"
    private const val SIZE_NOTE = "a private key of this size is in the file, see the row of the key"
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
