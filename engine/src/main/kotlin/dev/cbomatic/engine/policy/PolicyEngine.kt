package dev.cbomatic.engine.policy

import dev.cbomatic.api.ActionOwner
import dev.cbomatic.api.AlgFlag
import dev.cbomatic.api.AlgorithmProps
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.Asset
import dev.cbomatic.api.AssetIdentity
import dev.cbomatic.api.AssetType
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.ComponentNote
import dev.cbomatic.api.EntropyClass
import dev.cbomatic.api.Hndl
import dev.cbomatic.api.IdentityKeys
import dev.cbomatic.api.ModelOrder
import dev.cbomatic.api.ModelOrder.sortedDistinct
import dev.cbomatic.api.Occurrence
import dev.cbomatic.api.KeyProps
import dev.cbomatic.api.PinProps
import dev.cbomatic.api.ProtocolProps
import dev.cbomatic.api.QuantumStatus
import dev.cbomatic.api.RelationKind
import dev.cbomatic.api.RsaToday
import dev.cbomatic.api.RuleDeadline
import dev.cbomatic.api.RuleException
import dev.cbomatic.api.RuleHit
import dev.cbomatic.api.SecretKeyProps
import dev.cbomatic.api.Severity
import dev.cbomatic.api.Status
import dev.cbomatic.api.StatusPolicy
import dev.cbomatic.api.Usage
import dev.cbomatic.api.VendorAction
import dev.cbomatic.engine.merge.ComponentFacts
import dev.cbomatic.engine.merge.InputFacts
import dev.cbomatic.engine.merge.MergedAsset
import dev.cbomatic.engine.merge.ProofPlaces
import dev.cbomatic.engine.merge.RsaProof
import java.time.LocalDate
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** Policy output: assets with status, quantum status and hits (sorted by bomRef) and component notes (sorted). */
public data class PolicyResult(
    val assets: List<Asset>,
    val componentNotes: List<ComponentNote>,
    /** How many assets above the cap are not in [assets] (A.5). */
    val assetsDropped: Int,
    /** The deadline lines (§7.2) of the hits on [assets], each with the ref of its asset. */
    val deadlines: Set<RuleDeadline> = emptySet(),
    /** The same for [componentNotes], by component ref. */
    val componentDeadlines: Map<String, Set<RuleDeadline>> = emptyMap(),
)

/**
 * The policy engine (§7.1, A.4 evaluation order):
 * 1. evaluate every enabled `asset` rule on every asset (a rule with no `usage` key gets `usage: [CALLED, CONFIG]`);
 * 2. drop hits that `suppressedBy` removes;
 * 3. severity: `severityWhen` first, then `hndlRaise` (LOW → MEDIUM only with hndlExposure=yes and an effective owner
 *    of vendor-now or vendor-plan);
 * 4. effective action owner ([ActionOwners]);
 * 5. annotations add their sources;
 * 6. status: the most urgent rule status, else inheritance (certificate ← its public key's algorithm; key and key
 *    template ← their algorithm; pin ← matched certificate, else UNKNOWN; protocol ← its algorithms, else UNKNOWN; any
 *    other algorithm → UNKNOWN plus the INFO hit `UNKNOWN-ALG`, except a mode whose cipher is unknown (TRI01-3));
 * 7. quantum status the same way from quantum-status rules only;
 * 8. `componentNote` rules on components.
 * Rules with `effective` still fire before that date, with "From <date>: " in front of the message. Everything
 * date-dependent uses [asOf] only (A.3). At most [maxAssets] assets are returned (A.5 `assets-per-inventory`).
 */
public class PolicyEngine(
    private val pack: LoadedPack,
    private val asOf: LocalDate,
    private val maxAssets: Int = Int.MAX_VALUE,
    /** `rule-exceptions.yaml` (FIX06): a rule gives no hit on an asset whose occurrences all lie in excepted classes. */
    private val exceptions: List<RuleException> = emptyList(),
) {
    private val matcher = Matcher(asOf, pack.pack.params)
    private val rules = pack.enabledRules
    private val assetRules = rules.filter { it.kind == RuleKind.ASSET && it.id != StatusPolicy.UNKNOWN_ALG_RULE }
    private val annotations = rules.filter { it.kind == RuleKind.ANNOTATION }
    private val noteRules = rules.filter { it.kind == RuleKind.COMPONENT_NOTE }
    private val unknownAlg = pack.pack.rules.firstOrNull { it.id == StatusPolicy.UNKNOWN_ALG_RULE }

    public fun evaluate(assets: List<MergedAsset>, components: List<ComponentFacts>, input: InputFacts): PolicyResult {
        val byRef = assets.associateBy { it.bomRef }
        val kinds = components.associate { it.component.ref to it.component.kind }
        val kindOf = { ref: String -> kinds[ref] ?: ComponentKind.UNATTRIBUTED }
        // One instance per distinct hit: tens of thousands of assets can have the same few.
        val shared = HashMap<RuleHit, Hit>()
        val hits = assets.associate { a -> a.bomRef to hits(a, AssetSubject(a, byRef, input, kindOf), kindOf).map { h -> shared.getOrPut(h.hit) { h } } }
        val statuses = Inheritance(byRef, hits)
        val kept = withinCap(assets, hits)
        val keptRefs = if (kept.size == assets.size) null else kept.mapTo(HashSet()) { it.bomRef }
        val lines = HashSet<RuleDeadline>()
        val out = kept.map { merged ->
            val a = if (keptRefs == null) merged else merged.onlyReferring(keptRefs)
            val own = hits.getValue(a.bomRef)
            val (status, source) = statuses.status(a.bomRef)
            val from = source?.takeIf { keptRefs == null || it in keptRefs }
            val (quantum, _) = statuses.quantum(a.bomRef)
            val all = own.map { it.hit } + listOfNotNull(unknownAlgHit().takeIf { a.type == AssetType.ALGORITHM && !modeOnly(a) && own.none { it.rule.status != null } })
            // From the asset as merged, like the severity: the cap may have cut its references.
            val dated = (own.map { it.rule } + listOfNotNull(unknownAlg.takeIf { all.size > own.size })).filter { it.hasDeadline }
            if (dated.isNotEmpty()) AssetSubject(merged, byRef, input, kindOf).let { s -> dated.mapNotNullTo(lines) { deadline(it, s, a.bomRef) } }
            Asset(
                bomRef = a.bomRef, name = a.displayName, identity = AssetIdentity(IdentityKeys.SCHEME, a.identityKey), type = a.type, props = a.props,
                relations = a.relations, occurrences = a.occurrences, status = status, quantumStatus = quantum, statusInheritedFrom = from,
                ruleHits = all.sortedDistinct(ModelOrder.ruleHit), provenance = a.provenance, unobservable = sortedMapOf(),
                occurrencesOmitted = a.occurrencesOmitted, declared = a.declared, storedOnlyInLibraryOrNativeFiles = a.storedOnlyInLibraryOrNativeFiles,
                rsaToday = RsaTodayOf.of(a, own.map { it.rule }), rsaUseNotKnownAt = a.proofs[RsaProof.USE_OPEN]?.places.orEmpty(),
                rsaUseNotKnownOmitted = a.proofs[RsaProof.USE_OPEN]?.omitted ?: 0,
            )
        }
        val noteLines = HashMap<String, HashSet<RuleDeadline>>()
        val notes = components.flatMap { c ->
            val s = ComponentSubject(c, input)
            val matched = noteRules.filter { r -> r.match?.let { matcher.matches(it, s) } ?: true }
            matched.mapNotNull { deadline(it, s, c.component.ref) }.takeIf { it.isNotEmpty() }?.let { noteLines.getOrPut(c.component.ref) { HashSet() }.addAll(it) }
            matched.map { r -> ComponentNote(c.component.ref, hit(r, severity(r, s), base(r))) }
        }.sortedDistinct(ModelOrder.componentNote)
        return PolicyResult(out.sortedBy { it.bomRef }, notes, assets.size - kept.size, lines, noteLines)
    }

    /** The deadline line of a hit of [r] on [s] (§7.2): the first `deadlines` entry that matches, or the older `deadline`. */
    private fun deadline(r: Rule, s: MatchSubject, ref: String): RuleDeadline? =
        r.deadlines.firstOrNull { d -> d.condition?.let { matcher.matches(it, s) } ?: true }?.let { r.line(it, ref) } ?: r.oldLine(ref)

    private val Rule.hasDeadline: Boolean get() = deadline != null || deadlines.isNotEmpty()

    /**
     * The first [maxAssets] assets by worst severity (an asset with no rule hit counts as INFO), then bomRef: the least
     * severe assets are dropped first, and the choice depends on nothing but the assets (A.5).
     */
    private fun withinCap(assets: List<MergedAsset>, hits: Map<String, List<Hit>>): List<MergedAsset> {
        if (assets.size <= maxAssets) return assets
        val worst = { a: MergedAsset -> hits.getValue(a.bomRef).minOfOrNull { it.hit.severity } ?: Severity.INFO }
        return assets.sortedWith(compareBy<MergedAsset> { worst(it) }.thenBy { it.bomRef }).take(maxAssets)
    }

    /** This asset without its references to assets that are not in [refs]. */
    private fun MergedAsset.onlyReferring(refs: Set<String>): MergedAsset {
        val p = props
        val relationsLeft = relations.mapValues { (_, targets) -> targets.filter { it in refs } }.filterValues { it.isNotEmpty() }.toSortedMap()
        return copy(relations = relationsLeft, props = if (p is PinProps && p.matchedCertRef !in refs) p.copy(matchedCertRef = null) else p)
    }

    /** A rule hit before status selection. */
    private class Hit(val rule: Rule, val hit: RuleHit)

    /** Steps 1–5 for one asset. */
    private fun hits(a: MergedAsset, s: AssetSubject, kindOf: (String) -> ComponentKind): List<Hit> {
        // A rule that needs a proof matches only with places that have it; excepted classes prove nothing (F02a).
        val places = HashMap<String, ProofPlaces>()
        val matched = assetRules.filter { r ->
            applies(r, s) && (proofOf(r, a)?.let { p -> proven(r.id, p, a)?.also { places[r.id] = it } != null } ?: true)
        }
        val ids = matched.map { it.id }.toSet()
        val kept = matched.filter { r -> r.suppressedBy.none { it in ids } && (r.id in places || !excepted(r.id, a)) }
        val today = RsaTodayOf.of(a, kept)
        return kept.map { r ->
            val proof = places[r.id]
            val owner = ActionOwners.effective(base(r), if (proof == null) a else a.copy(occurrences = proof.places), kindOf)
            var sev = severity(r, s)
            if (r.hndlRaise && sev == Severity.LOW && AssetSubject.hndl(a) == Hndl.YES && owner in VENDOR) sev = Severity.MEDIUM
            val extra = annotations.filter { an -> annotates(an, r, s) }.flatMap { it.sources }
            var own = hit(r, sev, owner, extra, MessageNotes.note(r.id, a, proof?.places ?: a.occurrences))
            MessageNotes.replacement(r.id, a)?.let { own = own.copy(message = it) }
            // "Not a weakness today" is only true of an entry that nothing calls weak, open or unread.
            if (r.id == MessageNotes.QV_RSA && today != RsaToday.FINE_TODAY) own = own.copy(message = own.message.replace(MessageNotes.NOT_WEAK_TODAY, MessageNotes.FUTURE_ONLY))
            // C12: in findings.csv only "What to do" is free text, so a bundled private key says it there.
            if (a.storedOnlyInLibraryOrNativeFiles && (a.props as? KeyProps)?.keyType == PRIVATE_KEY) own = own.copy(whatToDo = "${own.whatToDo} $BUNDLED_PRIVATE_KEY".trim())
            // Places are kept on the hit only when they differ from the asset's own list.
            val narrowed = proof != null && (proof.places != a.occurrences || proof.omitted != a.occurrencesOmitted)
            Hit(r, own.copy(message = MessageNotes.fill(own.message, a), places = if (narrowed) proof.places else emptyList(), placesOmitted = if (narrowed) proof.omitted else 0))
        }
    }

    /** The proof [r] needs on [a]: its own, or for a weak hash beside a self-signature the signature in use (F02i). */
    private fun proofOf(r: Rule, a: MergedAsset): String? =
        r.proof ?: RsaProof.SIGNATURE_USED.takeIf { r.id in SIGNATURE_RULES && it in a.proofs }

    /** The places of [proof] outside the classes excepted from [rule]; null when there are none. */
    private fun proven(rule: String, proof: String, a: MergedAsset): ProofPlaces? {
        val all = a.proofs[proof] ?: return null
        // With places left out by the cap nothing is excepted, as for any other rule.
        if (all.omitted > 0) return all
        val left = all.places.filterNot { exceptedPlace(rule, it) }
        return if (left.isEmpty()) null else ProofPlaces(left, 0)
    }

    private fun applies(r: Rule, s: MatchSubject): Boolean {
        val m = r.match ?: JsonObject(emptyMap())
        val withUsage = if (Matcher.USAGE in m) m else JsonObject(m + (Matcher.USAGE to DEFAULT_USAGE))
        return matcher.matches(withUsage, s)
    }

    /** Annotation [an] applies to a hit of rule [r] when `annotates.status` lists r's status and the rest matches the asset. */
    private fun annotates(an: Rule, r: Rule, s: MatchSubject): Boolean {
        val a = an.annotates ?: return false
        val statuses = a[STATUS]?.let { e -> (e as? JsonArray)?.map { (it as JsonPrimitive).content } ?: listOf((e as JsonPrimitive).content) }
        if (statuses != null && (r.status == null || statuses.none { it.equals(r.status.name, ignoreCase = true) })) return false
        val rest = JsonObject(a - STATUS)
        return matcher.matches(if (Matcher.USAGE in rest) rest else JsonObject(rest + (Matcher.USAGE to JsonPrimitive(Matcher.ANY))), s)
    }

    private fun severity(r: Rule, s: MatchSubject): Severity =
        r.severityWhen.firstOrNull { matcher.matches(it.condition, s) }?.then ?: r.severity ?: Severity.INFO

    private fun base(r: Rule): ActionOwner = r.actionOwner ?: ActionOwner.NONE

    private fun hit(r: Rule, severity: Severity, owner: ActionOwner, extraSources: List<String> = emptyList(), note: String? = null): RuleHit {
        val base = r.message ?: r.title ?: r.id
        val text = if (note == null) base else "$base $note"
        val effective = r.effectiveDate
        val message = if (effective != null && asOf.isBefore(effective)) "From $effective: $text" else text
        return RuleHit(r.id, severity, owner, message, r.whatToDo.orEmpty(), r.cwe.distinct().sorted(), (r.sources + extraSources).distinct())
    }

    /**
     * True if a `rule-exceptions.yaml` entry for [rule] covers the class of every occurrence of [a]. An asset with
     * occurrences left out by the cap, or with an occurrence that has no class, is never excepted.
     */
    private fun excepted(rule: String, a: MergedAsset): Boolean =
        a.occurrences.isNotEmpty() && a.occurrencesOmitted == 0 && a.occurrences.all { exceptedPlace(rule, it) }

    private fun exceptedPlace(rule: String, o: Occurrence): Boolean {
        val cls = o.loc.symbol?.substringBefore("->")?.takeIf { it.startsWith("L") && it.endsWith(";") }?.let { it.substring(1, it.length - 1).replace('/', '.') }
        return cls != null && exceptions.any { it.rule == rule && it.covers(cls) }
    }

    /**
     * A mode whose cipher is not known (a standalone `GCMParameterSpec`, TRI01-3): its status stays `UNKNOWN`, but it
     * is not an unknown algorithm name, so it gets no `UNKNOWN-ALG` hit (FIX06 decision, see auto-decisions.md).
     */
    private fun modeOnly(a: MergedAsset): Boolean = (a.props as? AlgorithmProps)?.let { it.base == UNKNOWN_BASE && it.mode != null } == true

    /** Engine-generated `UNKNOWN-ALG` (step 6): the pack's texts when it defines the rule, else built-in ones. */
    private fun unknownAlgHit(): RuleHit = unknownAlg?.let { hit(it, it.severity ?: Severity.INFO, ActionOwner.NONE) }
        ?: RuleHit(StatusPolicy.UNKNOWN_ALG_RULE, Severity.INFO, ActionOwner.NONE, UNKNOWN_ALG_MESSAGE, UNKNOWN_ALG_TODO, emptyList(), emptyList())

    /** Steps 6 and 7: own status from hits, else inherited, memoised; a cycle or missing target gives UNKNOWN. */
    private inner class Inheritance(private val byRef: Map<String, MergedAsset>, private val hits: Map<String, List<Hit>>) {
        private val status = mutableMapOf<String, Pair<Status, String?>>()
        private val quantum = mutableMapOf<String, Pair<QuantumStatus, String?>>()

        fun status(ref: String, depth: Int = 0): Pair<Status, String?> = status.getOrPut(ref) {
            StatusPolicy.mostUrgent(hits[ref].orEmpty().mapNotNull { it.rule.status })?.let { it to null }
                ?: inherit(ref, depth, Status.UNKNOWN, StatusPolicy.precedence) { r, d -> status(r, d).first }
        }

        fun quantum(ref: String, depth: Int = 0): Pair<QuantumStatus, String?> = quantum.getOrPut(ref) {
            StatusPolicy.mostUrgentQuantum(hits[ref].orEmpty().mapNotNull { it.rule.quantum })?.let { it to null }
                ?: inherit(ref, depth, QuantumStatus.UNKNOWN, StatusPolicy.quantumPrecedence) { r, d -> quantum(r, d).first }
        }

        /** The most urgent inheritance source of [ref] (§7.1, A.4 step 6) and its value; [fallback] when there is none. */
        private fun <T> inherit(ref: String, depth: Int, fallback: T, order: List<T>, value: (String, Int) -> T): Pair<T, String?> {
            if (depth > MAX_DEPTH) return fallback to null
            val sources = sources(byRef[ref] ?: return fallback to null).filter { it in byRef }
            val best = sources.map { it to value(it, depth + 1) }.minWithOrNull(compareBy<Pair<String, T>> { order.indexOf(it.second) }.thenBy { it.first })
            return best?.let { it.second to it.first } ?: (fallback to null)
        }

        private fun sources(a: MergedAsset): List<String> = when (a.type) {
            AssetType.CERTIFICATE -> a.relations[RelationKind.PUBLIC_KEY].orEmpty().flatMap { byRef[it]?.relations?.get(RelationKind.ALGORITHM).orEmpty() }
            AssetType.KEY, AssetType.KEY_TEMPLATE, AssetType.PROTOCOL -> a.relations[RelationKind.ALGORITHM].orEmpty()
            AssetType.PIN -> listOfNotNull((a.props as PinProps).matchedCertRef)
            AssetType.ALGORITHM, AssetType.SECRET_KEY -> emptyList()
        }
    }

    public companion object {
        private const val STATUS = "status"
        private const val PRIVATE_KEY = "private-key"
        private const val BUNDLED_PRIVATE_KEY = "Treat it as exposed until whoever wrote that code, possibly you, confirms it is a public test key."
        private const val MAX_DEPTH = 8
        private const val UNKNOWN_BASE = "UNKNOWN"
        private val VENDOR = setOf(ActionOwner.VENDOR_NOW, ActionOwner.VENDOR_PLAN)

        /** Rules that a self-signature must not trigger; beside one, only the signatures in use are their places. */
        private val SIGNATURE_RULES = setOf("WEAK-MD5-SIG", "WEAK-SHA1-SIG")
        private val DEFAULT_USAGE = JsonArray(listOf(JsonPrimitive(Usage.CALLED.name), JsonPrimitive(Usage.CONFIG.name)))
        public const val UNKNOWN_ALG_MESSAGE: String = "Algorithm not classified by any rule."
        public const val UNKNOWN_ALG_TODO: String = "Check the algorithm name; if it is a real algorithm, report it so a rule can be added."
    }
}

/**
 * Message additions that depend on the asset (A.4 default pack): the bare-"AES" note on `WEAK-AES-ECB` with
 * `DEFAULTED_MODE`, the low-entropy note on `FIND-HARDCODED-KEY`, and the expiry date on `PIN-EXPIRY` (§7.3). Only
 * engine-made text and a date reach the message, never input strings.
 */
internal object MessageNotes {
    const val AES_ECB: String = "WEAK-AES-ECB"
    const val HARDCODED_KEY: String = "FIND-HARDCODED-KEY"
    const val PIN_EXPIRY: String = "PIN-EXPIRY"
    const val QV_RSA: String = "QV-RSA"
    private const val WEAK_RSA_KEY = "WEAK-RSA-LT2048"
    private const val CHECK_RSA_RAW = "CHECK-RSA-RAW"
    const val NOT_WEAK_TODAY: String = "This is about the future, not a weakness today."
    const val FUTURE_ONLY: String = "This is about the future."
    const val NO_SIZE_NOTE: String = "The scan could not read the key size. Confirm that it is at least 2048 bits."
    const val SOME_SIZE_NOTE: String = "The scan could not read every key size. Confirm that each is at least 2048 bits."
    const val USE_NOT_KNOWN_NOTE: String =
        "The scan could not see whether this place encrypts. RSA encryption with this padding is weak; decrypting old data is not reported as weak."
    const val BUNDLED_KEY_NOTE: String =
        "The key is stored inside bundled code. The scan does not show whether the app uses it. Ask the owner of that code."
    const val RAW_DECRYPT_NOTE: String = "For decryption, check that the code itself verifies and removes the padding after this call."
    private val RAW_RSA_RULES = setOf("WEAK-RSA-RAW", "CHECK-RSA-RAW")
    const val BARE_RSA_NOTE: String = "On Android, \"RSA\" without a padding name means no padding."
    const val UNREAD_PROVIDER: String = "The provider is not certain, so the scan cannot tell whether this call adds padding."
    const val DEFAULTED_MODE_NOTE: String = "(Android default for bare \"AES\")"
    const val LOW_ENTROPY_NOTE: String = "The key is low-entropy (guessable)."

    /**
     * The message that stands in place of the rule's own. `CHECK-RSA-RAW` on an asset without a padding comes from a bare
     * "RSA" whose provider is not certain (F02c): that it adds no padding is then not known.
     */
    fun replacement(ruleId: String, a: MergedAsset): String? =
        UNREAD_PROVIDER.takeIf { ruleId == CHECK_RSA_RAW && (a.props as? AlgorithmProps)?.padding == null }

    /** The addition to the message of [ruleId] on [a]; [places] are those of the hit. */
    fun note(ruleId: String, a: MergedAsset, places: List<Occurrence>): String? = when (val p = a.props) {
        is AlgorithmProps -> algorithm(ruleId, a, p, places)
        is SecretKeyProps -> LOW_ENTROPY_NOTE.takeIf { ruleId == HARDCODED_KEY && p.secret.entropy == EntropyClass.LOW }
        is PinProps -> p.expiration?.takeIf { ruleId == PIN_EXPIRY }?.let { "Pinning is disabled after $it (Android fails open)." }
        else -> null
    }

    private fun algorithm(ruleId: String, a: MergedAsset, p: AlgorithmProps, places: List<Occurrence>): String? {
        // The raw algorithm name is the first resolved argument of a place; one without "/" names no padding.
        val bare = ruleId in RAW_RSA_RULES && AlgFlag.PROVIDER_DEFAULT_PADDING in p.flags &&
            !places.all { o -> (o.resolvedArgs.firstOrNull() as? ArgValue.Const)?.v?.contains('/') == true }
        return listOfNotNull(
            DEFAULTED_MODE_NOTE.takeIf { ruleId == AES_ECB && AlgFlag.DEFAULTED_MODE in p.flags },
            RAW_DECRYPT_NOTE.takeIf { ruleId == CHECK_RSA_RAW && ("decrypt" in p.functions || "unwrap" in p.functions) },
            BARE_RSA_NOTE.takeIf { bare },
            (if (RsaTodayOf.someSizeRead(p)) SOME_SIZE_NOTE else NO_SIZE_NOTE).takeIf { ruleId == QV_RSA && !RsaTodayOf.sizeRead(p) },
            USE_NOT_KNOWN_NOTE.takeIf { ruleId == QV_RSA && a.proofs[RsaProof.USE_OPEN] != null },
            BUNDLED_KEY_NOTE.takeIf { ruleId == WEAK_RSA_KEY && a.rsaOnlyStored },
        ).joinToString(" ").ifEmpty { null }
    }

    /** `{sizes}` in a rule message: the possible key sizes of the asset, numbers and `unknown` only. */
    fun fill(message: String, a: MergedAsset): String {
        val sizes = (a.props as? AlgorithmProps)?.properties?.get(IdentityKeys.KEY_SIZES) ?: return message
        return message.replace("{sizes}", sizes.replace(",", " or "))
    }
}

/**
 * Effective action owner of a rule hit (A.4, §7.1):
 * - base `none` → none;
 * - occurrences = those with usage ≠ CAPABILITY (all if none);
 * - base `vendor-plan` and every occurrence is on a `stack=platform` protocol asset without a group list, or in APK signing → `platform`;
 * - every occurrence owned by LIBRARY or PROTECTOR → `library-owner`;
 * - otherwise the base owner.
 * The `platform` branch is applied to vendor-plan (QV-) rules only: a vendor-now finding on platform TLS or signing
 * (trust-all code, cleartext NSC, debug signer) is the vendor's own to fix (auto-decision P16a, logged).
 */
public object ActionOwners {
    private const val SIGNING = "signing"
    private val LIBRARY = setOf(ComponentKind.LIBRARY, ComponentKind.PROTECTOR)

    public fun effective(base: ActionOwner, a: MergedAsset, kindOf: (String) -> ComponentKind): ActionOwner {
        if (base == ActionOwner.NONE) return ActionOwner.NONE
        val occ = a.occurrences.filter { it.usage != Usage.CAPABILITY }.ifEmpty { a.occurrences }
        // A group list is set in code: the platform does not change it (N02).
        val platform = AssetSubject.isPlatformProtocol(a) && (a.props as ProtocolProps).tlsGroups.isNullOrEmpty()
        return when {
            base == ActionOwner.VENDOR_PLAN && occ.isNotEmpty() && occ.all { platform || it.analyzer == SIGNING } -> ActionOwner.PLATFORM
            occ.isNotEmpty() && occ.all { kindOf(it.componentRef) in LIBRARY } -> ActionOwner.LIBRARY_OWNER
            else -> base
        }
    }

    /** Vendor-action text (A.4) of a hit. */
    public fun vendorAction(hit: RuleHit): String = VendorAction.of(hit).label
}
