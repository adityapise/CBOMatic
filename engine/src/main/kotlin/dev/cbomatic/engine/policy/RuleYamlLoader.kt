@file:OptIn(ExperimentalSerializationApi::class)

package dev.cbomatic.engine.policy

import dev.cbomatic.engine.merge.RsaProof
import dev.cbomatic.api.CbomaticInternalException
import dev.cbomatic.api.CodeMeanings
import dev.cbomatic.api.PackRef
import dev.cbomatic.engine.config.SafeYaml
import dev.cbomatic.engine.config.YamlRuleException
import dev.cbomatic.engine.config.YamlValue
import dev.cbomatic.engine.runner.UsageException
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.time.LocalDate
import java.time.format.DateTimeParseException
import java.util.Locale
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.JsonUnquotedLiteral

/**
 * Loads a rule pack (A.4 "File and loading"): byte size checked first (≤ 5 MiB), composed to a node tree by
 * [SafeYaml] (no anchors or aliases, core tags only, no duplicate or non-scalar keys), converted to a [JsonElement]
 * (floats keep their source text), then decoded strictly. Every problem is `CBM-E011` (exit 2) with the message
 * "Rule <id>: <problem>" naming the field; parser text is never copied (§11.4).
 */
public object RuleYamlLoader {
    public const val CODE: String = "CBM-E011"
    public const val DEFAULT_RESOURCE: String = "/cbomatic/policy/default.yaml"
    public val W009: String = CodeMeanings.line("CBM-W009")
    private const val PACK = "Pack"

    private val json = Json {
        ignoreUnknownKeys = false
        isLenient = false
        coerceInputValues = false
        explicitNulls = false
    }

    /** `--policy default|<path>`. */
    public fun select(option: String): LoadedPack = if (option == DEFAULT) bundled() else fromPath(Path.of(option))

    /** The bundled default pack (P16b content). A missing or broken bundled pack is a bug: `CBM-E000`. */
    public fun bundled(): LoadedPack {
        val bytes = RuleYamlLoader::class.java.getResourceAsStream(DEFAULT_RESOURCE)?.use { it.readBytes() }
            ?: throw CbomaticInternalException("CBM-E000", "default rule pack missing")
        return load(bytes, "default.yaml", custom = false)
    }

    /** A user pack: marked "custom policy" in every output, with `CBM-W009` (§7.3). */
    public fun fromPath(path: Path): LoadedPack {
        val size = try {
            Files.size(path)
        } catch (_: IOException) {
            throw fail(PACK, "cannot read the policy file")
        }
        if (size > SafeYaml.MAX_BYTES) throw fail(PACK, "file is larger than 5 MiB")
        val bytes = try {
            Files.readAllBytes(path)
        } catch (_: IOException) {
            throw fail(PACK, "cannot read the policy file")
        }
        return load(bytes, "policy", custom = true)
    }

    public fun load(bytes: ByteArray, label: String, custom: Boolean): LoadedPack {
        val tree = try {
            toJson(SafeYaml.load(bytes, label))
        } catch (e: YamlRuleException) {
            throw fail(PACK, "${e.path}: ${e.message?.substringAfter(": ")}")
        }
        val root = tree as? JsonObject ?: throw fail(PACK, "not a map")
        unknown(root, ROOT_FIELDS)?.let { throw fail(PACK, "unknown field '$it'") }
        val header = root["pack"] as? JsonObject ?: throw fail(PACK, "missing field 'pack'")
        unknown(header, HEADER_FIELDS)?.let { throw fail(PACK, "unknown field 'pack.$it'") }
        val rulesJson = root["rules"] as? JsonArray ?: throw fail(PACK, "missing field 'rules'")
        rulesJson.forEachIndexed { i, r ->
            val obj = r as? JsonObject ?: throw fail("#${i + 1}", "not a map")
            val id = (obj["id"] as? JsonPrimitive)?.content ?: "#${i + 1}"
            checkRuleFields(id, obj)
        }
        val pack = try {
            json.decodeFromJsonElement(RulePack.serializer(), root)
        } catch (_: SerializationException) {
            throw decodeProblem(root)
        } catch (_: IllegalArgumentException) {
            throw decodeProblem(root)
        }
        check(pack)
        val ref = PackRef(pack.pack.id, pack.pack.version, date(PACK, "pack.date", pack.pack.date), date(PACK, "pack.reviewBy", pack.pack.reviewBy), custom)
        return LoadedPack(pack, ref, if (custom) listOf(W009) else emptyList())
    }

    // ---- checks ----------------------------------------------------------------------------------------------------

    private fun checkRuleFields(id: String, r: JsonObject) {
        unknown(r, RULE_FIELDS)?.let { throw fail(id, "unknown field '$it'") }
        (r["deadline"] as? JsonObject)?.let { d -> unknown(d, DEADLINE_FIELDS)?.let { throw fail(id, "unknown field 'deadline.$it'") } }
        if ("deadline" in r && "deadlines" in r) throw fail(id, "has both 'deadline' and 'deadlines'; use one")
        (r["deadlines"] as? JsonArray)?.forEachIndexed { i, w ->
            val o = w as? JsonObject ?: throw fail(id, "deadlines[$i] must be a map")
            unknown(o, DEADLINES_FIELDS)?.let { throw fail(id, "unknown field 'deadlines[$i].$it'") }
        }
        (r["severityWhen"] as? JsonArray)?.forEachIndexed { i, w ->
            val o = w as? JsonObject ?: throw fail(id, "severityWhen[$i] must be a map")
            unknown(o, WHEN_FIELDS)?.let { throw fail(id, "unknown field 'severityWhen[$i].$it'") }
        }
    }

    /** Semantic checks after decoding (A.4 schema comments). */
    private fun check(p: RulePack) {
        if (p.schemaVersion != 1) throw fail(PACK, "schemaVersion must be 1")
        val params = p.params.keys
        val ids = p.rules.map { it.id }
        ids.groupBy { it }.filterValues { it.size > 1 }.keys.firstOrNull()?.let { throw fail(it, "duplicate rule id") }
        for (r in p.rules) {
            if (!ID.matches(r.id)) throw fail(r.id, "id must match ${ID.pattern}")
            r.effective?.let { date(r.id, "effective", it) }
            r.suppressedBy.firstOrNull { it !in ids }?.let { throw fail(r.id, "suppressedBy names unknown rule '$it'") }
            if (r.proof != null && r.proof !in RsaProof.ALL) throw fail(r.id, "unknown proof '${r.proof}'")
            if (r.source != null && r.source !is JsonPrimitive && !(r.source is JsonArray && r.source.all { it is JsonPrimitive && it.isString })) {
                throw fail(r.id, "source must be a string or a list of strings")
            }
            if (r.quantumStatus != null && !quantumRule(r.id)) throw fail(r.id, "quantumStatus is allowed only on QV-, PQC-, HYB- and -OK rules")
            if (r.hndlRaise && !r.id.startsWith("QV-")) throw fail(r.id, "hndlRaise is allowed only on QV- rules")
            checkDeadlines(r, params)
            when (r.kind) {
                RuleKind.ANNOTATION -> {
                    val a = r.annotates ?: throw fail(r.id, "missing field 'annotates'")
                    if (r.match != null) throw fail(r.id, "an annotation has 'annotates', not 'match'")
                    validate(r.id, a, MatchKeys.ASSET + MatchKeys.ANNOTATION, params, "annotates")
                }
                RuleKind.ASSET -> {
                    if (r.severity == null) throw fail(r.id, "missing field 'severity'")
                    if (r.actionOwner == null) throw fail(r.id, "missing field 'actionOwner'")
                    r.match?.let { validate(r.id, it, MatchKeys.ASSET, params, "match") }
                    r.severityWhen.forEachIndexed { i, w -> validate(r.id, w.condition, MatchKeys.ASSET, params, "severityWhen[$i].if") }
                }
                RuleKind.COMPONENT_NOTE -> {
                    if (r.severity == null) throw fail(r.id, "missing field 'severity'")
                    if (r.actionOwner == null) throw fail(r.id, "missing field 'actionOwner'")
                    if (r.status != null) throw fail(r.id, "a component note sets no status")
                    r.match?.let { validate(r.id, it, MatchKeys.COMPONENT, params, "match") }
                    r.severityWhen.forEachIndexed { i, w -> validate(r.id, w.condition, MatchKeys.COMPONENT, params, "severityWhen[$i].if") }
                }
            }
        }
    }

    /** `deadlines` (§7.2): known conditions, one kind of date per column, and nothing after the entry for the rest. */
    private fun checkDeadlines(r: Rule, params: Set<String>) {
        val keys = if (r.kind == RuleKind.COMPONENT_NOTE) MatchKeys.COMPONENT else MatchKeys.ASSET
        r.deadlines.forEachIndexed { i, d ->
            val at = "deadlines[$i]"
            if (d.appliesTo.isNullOrBlank()) throw fail(r.id, "missing field '$at.appliesTo'")
            if (d.deprecatedNow && d.deprecatedAfter != null) throw fail(r.id, "$at has both 'deprecated_now' and 'deprecated_after'")
            if (d.disallowedNow && d.disallowedAfter != null) throw fail(r.id, "$at has both 'disallowed_now' and 'disallowed_after'")
            if (d.condition == null && i != r.deadlines.lastIndex) throw fail(r.id, "$at has no 'if', so it must be the last entry")
            d.condition?.let { validate(r.id, it, keys, params, "$at.if") }
        }
    }

    private fun validate(id: String, m: JsonObject, keys: Set<String>, params: Set<String>, where: String) {
        try {
            Matcher.validate(m, keys, params, where)
        } catch (e: MatchException) {
            throw fail(id, e.message.orEmpty())
        }
    }

    private fun quantumRule(id: String) = id.startsWith("QV-") || id.startsWith("PQC-") || id.startsWith("HYB-") || id.endsWith("-OK")

    /** A field-level reason for a decode failure, found by decoding each rule alone; never the parser's text. */
    private fun decodeProblem(root: JsonObject): UsageException {
        (root["pack"] as? JsonObject)?.entries?.firstOrNull { (_, v) -> v !is JsonPrimitive || !v.isString }
            ?.let { return fail(PACK, "field 'pack.${it.key}' must be a string (quote it)") }
        (root["schemaVersion"] as? JsonPrimitive)?.takeIf { it.isString }?.let { return fail(PACK, "field 'schemaVersion' must be a number") }
        (root["params"] as? JsonObject)?.entries?.firstOrNull { (_, v) -> v !is JsonPrimitive }
            ?.let { return fail(PACK, "field 'params.${it.key}' must be a scalar") }
        (root["rules"] as? JsonArray)?.forEachIndexed { i, r ->
            val obj = r as? JsonObject ?: return fail("#${i + 1}", "not a map")
            val id = (obj["id"] as? JsonPrimitive)?.content ?: "#${i + 1}"
            val bad = obj.keys.firstOrNull { k -> !decodes(JsonObject(mapOf("id" to JsonPrimitive(id), k to obj.getValue(k)))) }
            if (bad != null) return fail(id, "field '$bad' has a wrong type or value")
            if (!decodes(obj)) return fail(id, "a required field is missing")
        }
        return fail(PACK, "a field has a wrong type or value")
    }

    private fun decodes(rule: JsonObject): Boolean = try {
        json.decodeFromJsonElement(Rule.serializer(), rule).let { true }
    } catch (_: SerializationException) {
        false
    } catch (_: IllegalArgumentException) {
        false
    }

    private fun date(id: String, field: String, text: String): LocalDate = try {
        LocalDate.parse(text)
    } catch (_: DateTimeParseException) {
        throw fail(id, "$field must be a date YYYY-MM-DD")
    }

    private fun unknown(o: JsonObject, allowed: Set<String>): String? = o.keys.firstOrNull { it !in allowed }

    /** `CBM-E011` "Rule <id>: <problem>." (§9.2); pack-level problems say "Pack: …". */
    private fun fail(id: String, problem: String): UsageException =
        UsageException(CODE, if (id == PACK) "Pack: $problem." else "Rule $id: $problem.")

    /** YAML tree → JSON (A.4): int → number, bool → boolean, null → null, float → its source text unquoted. */
    internal fun toJson(v: YamlValue): JsonElement = when (v) {
        is YamlValue.Map -> JsonObject(v.entries.mapValues { toJson(it.value) })
        is YamlValue.Seq -> JsonArray(v.items.map { toJson(it) })
        is YamlValue.Scalar -> when (v.tag) {
            "int" -> v.text.toLongOrNull()?.let { JsonPrimitive(it) } ?: JsonUnquotedLiteral(v.text)
            "float" -> JsonUnquotedLiteral(v.text)
            "bool" -> JsonPrimitive(v.text.lowercase(Locale.ROOT) == "true")
            "null" -> JsonNull
            else -> JsonPrimitive(v.text)
        }
    }

    /** `--policy default`: the bundled pack. */
    public const val DEFAULT: String = "default"
    private val ID = Regex("^[A-Z0-9]+(-[A-Z0-9]+)*$")
    private val ROOT_FIELDS = setOf("schemaVersion", "pack", "params", "rules")
    private val HEADER_FIELDS = setOf("id", "version", "date", "reviewBy")
    private val DEADLINE_FIELDS = setOf("deprecated_after", "disallowed_after", "jurisdiction")
    private val DEADLINES_FIELDS = DEADLINE_FIELDS + setOf("if", "appliesTo", "deprecated_now", "disallowed_now")
    private val WHEN_FIELDS = setOf("if", "then")
    private val RULE_FIELDS = setOf(
        "id", "kind", "enabled", "title", "match", "status", "quantumStatus", "severity", "severityWhen", "hndlRaise", "suppressedBy", "proof",
        "actionOwner", "message", "whatToDo", "cwe", "masvs", "source", "status_of_source", "deadline", "deadlines", "effective", "annotates",
    )
}

/** The A.4 match keys per subject. Keys of the wrong asset type are allowed and read as null (no hit). */
public object MatchKeys {
    public val INPUT: Set<String> = setOf(
        "input.janus", "input.debuggable", "input.minSdk", "input.v1Only", "input.v1Sha1Only", "signing.v32.hybridPair", "signing.v32.stripped",
    )
    public val ANY_ASSET: Set<String> = setOf("assetType", "owners", "name", "provenanceConflict")
    public val ALGORITHM: Set<String> = setOf(
        "base", "family", "taxonomy", "primitive", "mode", "padding", "keySize", "curve", "digest", "mgfDigest", "tagLengthBits", "iterations",
        "functions", "purpose", "provider", "flags", "raw", "keySizeMin", "keySizeMax", "keySizeUnknown",
    )
    public val CERTIFICATE: Set<String> = setOf(
        "roles", "caRole", "publicKey.taxonomy", "publicKey.curve", "publicKey.size", "pinnedOrAnchored", "inPublicRootStore", "notAfter", "debugSigner",
    )
    public val KEY: Set<String> = setOf("keyKind", "privateKeyShipped", "size")
    public val SECRET_KEY: Set<String> = setOf("entropy", "length")
    public val PIN: Set<String> = setOf("alg", "pinSetSize", "expiration", "source", "base64")
    public val KEY_TEMPLATE: Set<String> = setOf("alias")
    public val PROTOCOL: Set<String> = setOf(
        "type", "stack", "versions", "minExplicitVersion", "cipherSuites", "tlsGroups", "cleartextPermitted", "cleartextOnionOnly", "overridePins",
        "codeFindings",
    )
    public val ASSET: Set<String> = ANY_ASSET + ALGORITHM + CERTIFICATE + KEY + SECRET_KEY + PIN + KEY_TEMPLATE + PROTOCOL + INPUT
    public val COMPONENT: Set<String> = setOf("library", "version", "ecosystem", "markers") + INPUT

    /** Extra key of an annotation's `annotates`: the status of the annotated hit's rule. */
    public val ANNOTATION: Set<String> = setOf("status")
}
