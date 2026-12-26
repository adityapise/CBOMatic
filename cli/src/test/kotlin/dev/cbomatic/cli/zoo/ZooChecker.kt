package dev.cbomatic.cli.zoo

import dev.cbomatic.api.AlgorithmProps
import dev.cbomatic.api.Asset
import dev.cbomatic.api.AssetType
import dev.cbomatic.api.BomRefs
import dev.cbomatic.api.CertificateProps
import dev.cbomatic.api.DisplayNames
import dev.cbomatic.api.Inventory
import dev.cbomatic.api.KeyProps
import dev.cbomatic.api.KeyTemplateProps
import dev.cbomatic.api.PinProps
import dev.cbomatic.api.ProtocolProps
import dev.cbomatic.api.RelationKind
import dev.cbomatic.api.SecretKeyProps
import dev.cbomatic.api.UnknownSigningBlock
import dev.cbomatic.engine.config.YamlValue
import dev.cbomatic.engine.normalise.Normaliser

/** One line of `build/reports/zoo/recall.csv` (A.11): `artefact,case,field,expected,actual,ok`. */
internal data class RecallRow(val artefact: String, val case: String, val field: String, val expected: String, val actual: String, val ok: Boolean)

/** Rows for recall.csv and the A.11 failures (empty = the artefact passes). */
internal data class CheckResult(val rows: List<RecallRow>, val failures: List<String>)

/**
 * Applies the A.11 rules of one expected.yaml to one [Inventory]:
 * - FAIL on an expectation not met that is not in `knownMisses`;
 * - FAIL on a known miss that now passes ("move it to expect");
 * - FAIL on an asset that matches neither an expectation nor an `allowExtraAssets` bomRef glob.
 * `symbol` (and `absent` with a symbol) is checked only when [debug] (artefact name contains "debug": R8 renames).
 *
 * Recall field names are `<TYPE>:<name>#<field>` for asset entries (`#asset` = the asset was found),
 * `component:<name>#…`, `componentNote:<rule>#present`, `absent:<rule>#absent` and `coverage#level`.
 */
internal class ZooChecker(
    private val expected: ExpectedFile,
    private val inventory: Inventory,
    private val debug: Boolean,
    private val unknownSigningBlocks: List<UnknownSigningBlock> = emptyList(),
) {
    private val artefact = expected.artefact
    private val assetsByRef = inventory.assets.associateBy { it.bomRef }
    private val componentsByRef = inventory.components.associateBy { it.ref }

    /** A check before known misses are applied; [key] is the short field name knownMisses refers to. */
    private data class Row(val entry: Expectation?, val case: String, val key: String, val field: String, val expected: String, val actual: String, val ok: Boolean, val hint: String? = null)

    private val selected = mutableMapOf<Int, Asset>()

    fun check(): CheckResult {
        val rows = mutableListOf<Row>()
        val failures = mutableListOf<String>()
        // Full entries first, so that sameAssetAs can point at their asset.
        val ordered = expected.expect.sortedBy { if (it.sameAssetAs == null) 0 else 1 }
        for (e in ordered) {
            when {
                e.asset != null -> rows += assetEntry(e, e.asset, failures)
                e.absent != null -> absentEntry(e, e.absent)?.let { rows += it }
                e.componentNote != null -> rows += componentNoteEntry(e, e.componentNote)
                e.component != null -> rows += componentEntry(e, e.component)
            }
        }
        expected.coverage?.let { level ->
            val actual = inventory.coverage.level
            rows += Row(null, "-", "coverage", "coverage#level", level.name, actual.name, actual == level)
        }
        failures += applyKnownMisses(rows)
        failures += extraAssets()
        val recall = rows.map { RecallRow(artefact, it.case, it.field, it.expected, it.actual, it.ok) }
            .sortedWith(compareBy<RecallRow>({ it.artefact }, { it.case }, { it.field }, { it.expected }, { it.actual }, { it.ok }))
        return CheckResult(recall, failures)
    }

    // ---- asset entries ----

    private fun assetEntry(e: Expectation, ref: AssetRef, failures: MutableList<String>): List<Row> {
        val rows = mutableListOf<Row>()
        val label = ref.label
        val asset: Asset?
        if (e.sameAssetAs != null) {
            val full = expected.expect.firstOrNull { it.case == e.sameAssetAs && it.sameAssetAs == null && it.asset?.type == ref.type }
            if (full == null) failures += "$artefact ${e.case} $label: sameAssetAs ${e.sameAssetAs} names no full ${ref.type} entry"
            val target = full?.let { selected[it.index] }
            asset = target?.takeIf { nameMatches(it, ref) }
            rows += Row(e, e.case, "sameAssetAs", "$label#sameAssetAs", e.sameAssetAs, target?.let { if (asset != null) "same" else "name differs: ${displayName(it)}" } ?: MISSING, asset != null)
        } else {
            val byName = inventory.assets.filter { it.type == ref.type && nameMatches(it, ref) }
            val pick = if (byName.size > 1) byName.filter { a -> e.fields.all { (k, v) -> field(a, k, v).second } } else byName
            asset = pick.singleOrNull()
            val actual = when {
                asset != null -> PRESENT
                byName.isEmpty() -> MISSING
                else -> "ambiguous: ${byName.size} assets named so, ${pick.size} match the fields"
            }
            val others = inventory.assets.filter { it.type == ref.type }.map { displayName(it) }.distinct().sorted()
            val hint = if (asset == null) "${ref.type} assets present: " + others.take(HINT_MAX).joinToString(", ").ifEmpty { "none" } + if (others.size > HINT_MAX) ", …" else "" else null
            rows += Row(e, e.case, "asset", "$label#asset", PRESENT, actual, asset != null, hint)
        }
        asset?.let { selected[e.index] = it }

        fun add(key: String, expectedText: String, check: (Asset) -> Pair<String, Boolean>) {
            val (actual, ok) = asset?.let(check) ?: (ASSET_MISSING to false)
            rows += Row(e, e.case, key, "$label#$key", expectedText, actual, ok)
        }
        e.fields.forEach { (k, v) -> add(k, render(v)) { a -> field(a, k, v) } }
        e.usage?.let { want ->
            add("usage", want.map { it.name }.sorted().joinToString(", ", "[", "]")) { a ->
                val have = a.occurrences.map { it.usage }.toSet()
                have.map { it.name }.sorted().joinToString(", ", "[", "]") to have.containsAll(want)
            }
        }
        e.owner?.let { want ->
            add("owner", want.name) { a ->
                val kinds = a.occurrences.map { componentsByRef[it.componentRef]?.kind?.name ?: "<unknown ref ${it.componentRef}>" }.distinct().sorted()
                kinds.joinToString(", ", "[", "]") to (want.name in kinds)
            }
        }
        e.minConfidence?.let { want ->
            add("minConfidence", want.name) { a ->
                val best = a.occurrences.minByOrNull { it.confidence.ordinal }?.confidence
                (best?.name ?: "<no occurrences>") to (best != null && best.ordinal <= want.ordinal)
            }
        }
        e.status?.let { want -> add("status", want.name) { a -> a.status.name to (a.status == want) } }
        e.quantumStatus?.let { want -> add("quantumStatus", want.name) { a -> a.quantumStatus.name to (a.quantumStatus == want) } }
        e.rules?.let { want ->
            add("rules", want.sorted().joinToString(", ", "[", "]")) { a ->
                val have = a.ruleHits.map { it.ruleId }.sorted()
                have.joinToString(", ", "[", "]") to (have == want.sorted().distinct())
            }
        }
        e.ruleSeverity.toSortedMap().forEach { (rule, sev) ->
            rows += Row(e, e.case, "ruleSeverity", "$label#ruleSeverity.$rule", sev.name,
                asset?.let { a -> a.ruleHits.firstOrNull { it.ruleId == rule }?.severity?.name ?: "<no hit>" } ?: ASSET_MISSING,
                asset?.ruleHits?.any { it.ruleId == rule && it.severity == sev } == true)
        }
        e.absentRules?.let { banned ->
            add("absentRules", banned.sorted().joinToString(", ", "[", "]")) { a ->
                val hit = a.ruleHits.map { it.ruleId }.filter { it in banned }.sorted()
                (if (hit.isEmpty()) "none" else hit.joinToString(", ", "[", "]")) to hit.isEmpty()
            }
        }
        e.finding?.let { rule -> add("finding", rule) { a -> (if (a.ruleHits.any { it.ruleId == rule }) rule else "<no hit>") to a.ruleHits.any { it.ruleId == rule } } }
        e.occurrences?.let { spec ->
            add("occurrences", listOfNotNull(spec.min?.let { "min $it" }, spec.inFiles.takeIf { it.isNotEmpty() }?.joinToString(", ", "in [", "]")).joinToString(" ")) { a ->
                val files = a.occurrences.map { it.loc.file }.distinct().sorted()
                val ok = (spec.min == null || a.occurrences.size >= spec.min) && spec.inFiles.all { want -> files.any { pathMatches(it, want) } }
                "${a.occurrences.size} in ${files.joinToString(", ", "[", "]")}" to ok
            }
        }
        if (debug && e.symbol != null) {
            add("symbol", e.symbol) { a ->
                val symbols = a.occurrences.mapNotNull { it.loc.symbol }
                val hit = symbols.firstOrNull { it.startsWith(e.symbol) }
                (hit ?: symbols.distinct().sorted().take(HINT_MAX).joinToString(", ", "[", "]")) to (hit != null)
            }
        }
        return rows
    }

    // ---- other entries ----

    private fun absentEntry(e: Expectation, spec: AbsentSpec): Row? {
        val field = "absent:${spec.rule}#absent"
        if (spec.symbol != null) {
            if (!debug) return null
            val offenders = inventory.assets.filter { a -> a.ruleHits.any { it.ruleId == spec.rule } && a.occurrences.any { it.loc.symbol?.startsWith(spec.symbol) == true } }
            return Row(e, e.case, "absent", field, "no hit with ${spec.symbol}", offenders.joinToString(", ") { it.bomRef }.ifEmpty { "none" }, offenders.isEmpty())
        }
        val ref = spec.asset ?: return absentEverywhere(e, spec.rule, field)
        val byName = inventory.assets.filter { it.type == ref.type && nameMatches(it, ref) }
        val candidates = byName.filter { a -> ref.match.all { (k, v) -> field(a, k, v).second } }
        val offenders = candidates.filter { a -> a.ruleHits.any { it.ruleId == spec.rule } }
        val actual = when {
            candidates.isEmpty() -> "no such asset"
            offenders.isEmpty() -> "none"
            else -> offenders.joinToString(", ") { it.bomRef }
        }
        return Row(e, e.case, "absent", field, "no ${spec.rule} on ${ref.label}", actual, offenders.isEmpty())
    }

    /** `absent: { rule }`: no asset, no component note and, for [UNKNOWN_SIGNING_BLOCK], no signing block has it. */
    private fun absentEverywhere(e: Expectation, rule: String, field: String): Row {
        val offenders = inventory.assets.filter { a -> a.ruleHits.any { it.ruleId == rule } }.map { it.bomRef } +
            inventory.componentNotes.filter { it.hit.ruleId == rule }.map { it.componentRef } +
            if (rule == UNKNOWN_SIGNING_BLOCK) unknownSigningBlocks.map { it.detail } else emptyList()
        return Row(e, e.case, "absent", field, "no $rule", offenders.joinToString(", ").ifEmpty { "none" }, offenders.isEmpty())
    }

    private fun componentNoteEntry(e: Expectation, spec: ComponentNoteSpec): List<Row> {
        val hit = inventory.componentNotes.any { it.hit.ruleId == spec.rule && componentsByRef[it.componentRef]?.kind == spec.component }
        val have = inventory.componentNotes.filter { it.hit.ruleId == spec.rule }.map { componentsByRef[it.componentRef]?.kind?.name ?: it.componentRef }.sorted()
        val rows = mutableListOf(Row(e, e.case, "componentNote", "componentNote:${spec.rule}#present", spec.component.name, have.joinToString(", ", "[", "]"), hit))
        // ComponentNote carries no location yet (open point for P16a): a symbol is reported on debug artefacts, never passes.
        if (debug && e.symbol != null) rows += Row(e, e.case, "symbol", "componentNote:${spec.rule}#symbol", e.symbol, UNMAPPED, false)
        return rows
    }

    private fun componentEntry(e: Expectation, spec: ComponentSpec): List<Row> {
        val c = inventory.components.firstOrNull { it.kind == spec.kind && it.name == spec.name }
        val label = "component:${spec.name}"
        val rows = mutableListOf(Row(e, e.case, "component", "$label#present", spec.kind.name, c?.kind?.name ?: MISSING, c != null))
        spec.version?.let { v -> rows += Row(e, e.case, "version", "$label#version", v, c?.let { it.version ?: NONE } ?: MISSING, c?.version == v) }
        // Component has no detectedBy field yet (open point for P08/P16a): reported, never passes.
        spec.detectedBy?.let { d -> rows += Row(e, e.case, "detectedBy", "$label#detectedBy", d, if (c == null) MISSING else UNMAPPED, false) }
        return rows
    }

    // ---- A.11 rules ----

    private fun applyKnownMisses(rows: List<Row>): List<String> {
        val failures = mutableListOf<String>()
        val covered = mutableSetOf<Row>()
        for (km in expected.knownMisses) {
            val mine = if (km.field == "asset") {
                rows.filter { r -> r.case == km.case && r.entry?.asset != null && r.entry.asset.name != RUNTIME_NAME && r.entry.sameAssetAs == null }
            } else {
                rows.filter { it.case == km.case && it.key == km.field }
            }
            if (mine.isEmpty()) {
                failures += "$artefact knownMisses { case: ${km.case}, field: ${km.field} } matches no expectation"
                continue
            }
            covered += mine
            val passing = if (km.field == "asset") mine.filter { it.key == "asset" && it.ok } else mine.filter { it.ok }
            passing.forEach { failures += "$artefact ${it.case} ${it.field}: known miss now passes (${km.reason}); move it to expect" }
        }
        rows.filter { !it.ok && it !in covered }.forEach { r ->
            failures += "$artefact ${r.case} ${r.field}: expected <${r.expected}>, actual <${r.actual}>" + (r.hint?.let { " ($it)" } ?: "")
        }
        return failures
    }

    private fun extraAssets(): List<String> {
        val matched = selected.values.map { it.bomRef }.toSet()
        val globs = expected.allowExtraAssets.map { glob(it) }
        return inventory.assets.filter { a -> a.bomRef !in matched && globs.none { it.matches(a.bomRef) } }
            .map { "$artefact unexpected asset ${it.bomRef} (${it.type} ${displayName(it)}): add an expectation or an allowExtraAssets glob" }
    }

    // ---- matching and fields ----

    private fun nameMatches(a: Asset, ref: AssetRef): Boolean {
        val p = a.props
        return when (ref.name) {
            RUNTIME_NAME -> p is AlgorithmProps && p.raw == Normaliser.RUNTIME
            PLATFORM_DEFAULT_NAME -> p is AlgorithmProps && p.raw == PLATFORM_DEFAULT
            else -> when (ref.type) {
                // KeyProps has no algorithm name: compare with the bomRef slug of the A.2 display name.
                AssetType.KEY -> a.bomRef.split(':').getOrNull(1) == BomRefs.slug(ref.name, BomRefs.prefix(AssetType.KEY))
                AssetType.PROTOCOL -> p is ProtocolProps && p.type.equals(ref.name, ignoreCase = true)
                else -> displayName(a) == ref.name
            }
        }
    }

    private fun displayName(a: Asset): String = when (val p = a.props) {
        is AlgorithmProps -> DisplayNames.algorithm(p.registryName, p.raw)
        is CertificateProps -> DisplayNames.certificate(commonName(p.subject), p.roles)
        is SecretKeyProps -> DisplayNames.secret(p.algorithm, p.secret.length)
        is KeyTemplateProps -> DisplayNames.keyTemplate(p.alias)
        is PinProps -> p.base64
        is ProtocolProps -> p.type.uppercase()
        is KeyProps -> a.bomRef.split(':').getOrElse(1) { a.bomRef }
    }

    /** Value of field [name] on [a] compared with [exp]: (actual as text, ok). */
    private fun field(a: Asset, name: String, exp: YamlValue): Pair<String, Boolean> {
        val actual = resolve(a, name)
        return when {
            actual === Resolved.Unmapped -> UNMAPPED to false
            name == "location" && actual is Resolved.Many -> {
                val want = ExpectedYaml.str(exp, name)
                render(actual) to actual.values.orEmpty().any { pathMatches(it, want) }
            }
            name == "host" && actual is Resolved.Many -> render(actual) to (ExpectedYaml.str(exp, name) in actual.values.orEmpty())
            exp is YamlValue.Seq && actual is Resolved.Many -> {
                val want = exp.items.map { render(it) }.toSet()
                val have = actual.values.orEmpty().toSet()
                render(actual) to if (name == "flags") have.containsAll(want) else (actual.values != null && have == want)
            }
            exp is YamlValue.Scalar && actual is Resolved.Many ->
                render(actual) to (exp.text == PLATFORM_DEFAULT && actual.values == null)
            exp is YamlValue.Scalar && actual is Resolved.One ->
                (actual.value ?: NONE) to (if (exp.text == RUNTIME_KEYSIZE && name == "keySize") actual.value == null else actual.value == exp.text)
            else -> render(actual) to false
        }
    }

    private sealed interface Resolved {
        data class One(val value: String?) : Resolved
        /** null = platform default (protocol lists). */
        data class Many(val values: List<String>?) : Resolved
        data object Unmapped : Resolved
    }

    private fun one(v: Any?): Resolved = Resolved.One(v?.toString())

    private fun many(v: List<Any>?): Resolved = Resolved.Many(v?.map { it.toString() }?.sorted())

    /** Maps an expected.yaml field name to the [Inventory] model (README table + A.2 display names). */
    private fun resolve(a: Asset, name: String): Resolved {
        if (name == "location") return many(a.occurrences.map { it.loc.file }.distinct())
        return when (val p = a.props) {
            is AlgorithmProps -> when (name) {
                "primitive" -> one(p.primitive)
                "mode" -> one(p.mode)
                "padding" -> one(p.padding)
                "keySize" -> one(p.keySize)
                "keySizeSource" -> one(p.keySizeSource)
                "paramSet" -> one(p.paramSet)
                "curve" -> one(p.curve)
                "digest" -> one(p.digest)
                "tagLengthBits" -> one(p.tagLengthBits)
                "iterations" -> one(p.iterations)
                "purpose" -> one(p.purpose?.let { kebab(it.name) })
                "provider" -> one(p.provider)
                "functions" -> many(p.functions)
                "flags" -> many(p.flags.map { it.name })
                else -> Resolved.Unmapped
            }
            is CertificateProps -> when (name) {
                "sha256" -> one(p.sha256)
                "notAfter" -> one(p.notAfter)
                "notBefore" -> one(p.notBefore)
                "roles" -> many(p.roles.map { it.name })
                "caRole" -> one(p.caRole.name)
                "inPublicRootStore" -> one(p.inPublicRootStore)
                "subject" -> one(p.subject)
                "pinDbLabel" -> one(p.pinDbLabel)
                "curve" -> one(related(a, RelationKind.PUBLIC_KEY)?.let { (it.props as? KeyProps)?.curve })
                else -> Resolved.Unmapped
            }
            is KeyProps -> when (name) {
                "keySize" -> one(p.size)
                "curve" -> one(p.curve)
                "spkiSha256" -> one(p.spkiSha256)
                "keyType" -> one(p.keyType)
                "securedBy" -> one(p.securedBy)
                else -> Resolved.Unmapped // "source" (dex-string, js): no KeyProps field yet (open point for P14a/b).
            }
            is SecretKeyProps -> when (name) {
                "keySize" -> one(p.secret.length * BITS_PER_BYTE)
                "entropy" -> one(p.secret.entropy.name)
                "sha256" -> one(p.sha256IfHighEntropy)
                "algorithm" -> one(p.algorithm)
                else -> Resolved.Unmapped
            }
            is KeyTemplateProps -> when (name) {
                "algorithm" -> one(related(a, RelationKind.ALGORITHM)?.let { displayName(it) })
                "keySize" -> one(p.size)
                "keySizeSource" -> one(p.sizeSource)
                "strongBox" -> one(p.strongBox)
                "userAuthenticationRequired" -> one(p.userAuthRequired)
                "unlockedDeviceRequired" -> one(p.unlockedDeviceRequired)
                "attestation" -> one(p.attestation)
                "purposes" -> many(p.purposes)
                "blockModes" -> many(p.blockModes)
                "paddings" -> many(p.paddings)
                "digests" -> many(p.digests)
                else -> Resolved.Unmapped
            }
            is PinProps -> when (name) {
                "alg" -> one(p.alg)
                "source" -> one(p.source)
                "expiration" -> one(p.expiration)
                "pinSetSize" -> one(p.pinSetSize)
                "host" -> many(p.hosts)
                "pinDbMatch" -> one(p.matchedCertRef?.let { assetsByRef[it]?.props as? CertificateProps }?.pinDbLabel)
                else -> Resolved.Unmapped // "appliesToStack": no PinProps field yet (open point for P11a).
            }
            is ProtocolProps -> when (name) {
                "stack" -> one(p.stack)
                "versions" -> many(p.versions)
                "cipherSuites" -> many(p.cipherSuites)
                "tlsGroups" -> many(p.tlsGroups)
                "cleartextPermitted" -> one(p.cleartextPermitted)
                "overridePins" -> one(p.overridePins)
                "appliesToStack" -> one(p.appliesToStack)
                "sslContextName" -> one(p.sslContextName)
                "platformRange" -> one(p.platformRange)
                else -> Resolved.Unmapped // "source" (nsc): no ProtocolProps field yet (open point for P11a).
            }
        }
    }

    private fun related(a: Asset, kind: RelationKind): Asset? = a.relations[kind]?.firstNotNullOfOrNull { assetsByRef[it] }

    private fun render(r: Resolved): String = when (r) {
        is Resolved.One -> r.value ?: NONE
        is Resolved.Many -> r.values?.joinToString(", ", "[", "]") ?: PLATFORM_DEFAULT
        Resolved.Unmapped -> UNMAPPED
    }

    internal companion object {
        const val PRESENT = "present"
        const val MISSING = "missing"
        const val ASSET_MISSING = "<asset missing>"
        const val NONE = "<none>"
        const val UNMAPPED = "<no model field>"
        /** The code `findings.csv` gives an unknown signing block; it is a fact about the file, not a rule. */
        const val UNKNOWN_SIGNING_BLOCK = "UNKNOWN_SIGNING_BLOCK"
        const val RUNTIME_NAME = "<runtime>"
        const val PLATFORM_DEFAULT_NAME = "<platform-default>"
        const val PLATFORM_DEFAULT = "platform-default"
        const val RUNTIME_KEYSIZE = "runtime"
        private const val HINT_MAX = 10
        private const val BITS_PER_BYTE = 8

        fun render(v: YamlValue): String = when (v) {
            is YamlValue.Scalar -> v.text
            is YamlValue.Seq -> v.items.map { render(it) }.sorted().joinToString(", ", "[", "]")
            is YamlValue.Map -> v.entries.entries.joinToString(", ", "{", "}") { (k, x) -> "$k: ${render(x)}" }
        }

        /** `in`/`location` match: the whole path, or the entry path after `!/`, or its last segments. */
        fun pathMatches(file: String, want: String): Boolean = file == want || file.endsWith("!/$want") || file.endsWith("/$want")

        /** bomRef glob: `*` is any run of characters, everything else literal. */
        fun glob(pattern: String): Regex = Regex(pattern.split('*').joinToString(".*") { Regex.escape(it) })

        fun kebab(enumName: String): String = enumName.lowercase().replace('_', '-')

        /** First `CN=` of an RFC 4514 name, with `\,`-style escapes removed. */
        fun commonName(subject: String?): String? {
            if (subject == null) return null
            val parts = mutableListOf<String>()
            val cur = StringBuilder()
            var i = 0
            while (i < subject.length) {
                val ch = subject[i]
                when {
                    ch == '\\' && i + 1 < subject.length -> { cur.append(subject[i + 1]); i++ }
                    ch == ',' || ch == '+' -> { parts += cur.toString(); cur.clear() }
                    else -> cur.append(ch)
                }
                i++
            }
            parts += cur.toString()
            return parts.map { it.trim() }.firstOrNull { it.startsWith("CN=", ignoreCase = true) }?.substring(3)
        }
    }
}
