package dev.cbomatic.cli.zoo

import dev.cbomatic.api.AssetType
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.QuantumStatus
import dev.cbomatic.api.Severity
import dev.cbomatic.api.Status
import dev.cbomatic.api.Usage
import dev.cbomatic.engine.config.SafeYaml
import dev.cbomatic.engine.config.YamlValue
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.name

/**
 * One `fixtures/expected/<artefact>.expected.yaml` (DESIGN A.11 plus the extension keys in `fixtures/expected/README.md`).
 * The loader is strict: an unknown key, a wrong type or an unknown enum value fails the load, so a typo can never make
 * an assertion disappear silently.
 */
internal data class ExpectedFile(
    val schemaVersion: Int,
    val artefact: String,
    val sha256: String,
    val expect: List<Expectation>,
    val knownMisses: List<KnownMiss>,
    val allowExtraAssets: List<String>,
    val coverage: CoverageLevel?,
)

/** `asset: { type, name }`; for `absent.asset` the other keys (e.g. `versions`) are match fields. */
internal data class AssetRef(val type: AssetType, val name: String, val match: Map<String, YamlValue>) {
    val label: String get() = "${type.name}:$name"
}

internal data class OccurrenceSpec(val min: Int?, val inFiles: List<String>)

/** `absent: { rule }` (no hit in the whole artefact), `absent: { rule, symbol }` or `absent: { rule, asset }`. */
internal data class AbsentSpec(val rule: String, val symbol: String?, val asset: AssetRef?)

internal data class ComponentNoteSpec(val rule: String, val component: ComponentKind)

internal data class ComponentSpec(val kind: ComponentKind, val name: String, val version: String?, val detectedBy: String?)

/** One `expect` entry; exactly one of [asset], [absent], [componentNote], [component] is set. */
internal data class Expectation(
    /** Position in the file (0-based), for messages and a stable order. */
    val index: Int,
    val case: String,
    val asset: AssetRef?,
    /** In file order; each listed field counts once for recall. */
    val fields: Map<String, YamlValue>,
    val usage: List<Usage>?,
    val owner: ComponentKind?,
    val minConfidence: Confidence?,
    val status: Status?,
    val quantumStatus: QuantumStatus?,
    val rules: List<String>?,
    val ruleSeverity: Map<String, Severity>,
    val symbol: String?,
    val sameAssetAs: String?,
    val occurrences: OccurrenceSpec?,
    val finding: String?,
    val absent: AbsentSpec?,
    val absentRules: List<String>?,
    val componentNote: ComponentNoteSpec?,
    val component: ComponentSpec?,
)

internal data class KnownMiss(val case: String, val field: String, val reason: String)

/** A broken expected.yaml; [path] is a `$.expect[3].fields` location. */
internal class ExpectedYamlException(path: String, message: String) : RuntimeException("$path: $message")

internal object ExpectedYaml {
    private val topKeys = setOf("schemaVersion", "artefact", "sha256", "expect", "knownMisses", "allowExtraAssets", "coverage")
    private val entryKeys = setOf(
        "case", "asset", "fields", "usage", "owner", "minConfidence", "status", "quantumStatus", "rules", "ruleSeverity", "symbol",
        "sameAssetAs", "occurrences", "finding", "absent", "absentRules", "componentNote", "component", "note",
    )
    private val assetOnlyKeys = entryKeys - setOf("case", "asset", "absent", "componentNote", "component", "note")

    fun load(file: Path): ExpectedFile = parse(Files.readAllBytes(file), file.name)

    fun parse(bytes: ByteArray, label: String): ExpectedFile {
        val root = map(SafeYaml.load(bytes, label), "$")
        keys(root, "$", topKeys)
        val schemaVersion = int(req(root, "schemaVersion", "$"), "$.schemaVersion")
        if (schemaVersion != 1) throw ExpectedYamlException("$.schemaVersion", "only schemaVersion 1 is known")
        val expect = seq(req(root, "expect", "$"), "$.expect").mapIndexed { i, v -> entry(i, map(v, "$.expect[$i]"), "$.expect[$i]") }
        val misses = root["knownMisses"]?.let { seq(it, "$.knownMisses") }.orEmpty().mapIndexed { i, v ->
            val p = "$.knownMisses[$i]"
            val m = map(v, p)
            keys(m, p, setOf("case", "field", "reason"))
            KnownMiss(str(req(m, "case", p), "$p.case"), str(req(m, "field", p), "$p.field"), str(req(m, "reason", p), "$p.reason"))
        }
        val coverage = root["coverage"]?.let { c ->
            val m = map(c, "$.coverage")
            keys(m, "$.coverage", setOf("level"))
            enum<CoverageLevel>(req(m, "level", "$.coverage"), "$.coverage.level")
        }
        return ExpectedFile(
            schemaVersion = schemaVersion,
            artefact = str(req(root, "artefact", "$"), "$.artefact"),
            sha256 = str(req(root, "sha256", "$"), "$.sha256"),
            expect = expect,
            knownMisses = misses,
            allowExtraAssets = root["allowExtraAssets"]?.let { strings(it, "$.allowExtraAssets") }.orEmpty(),
            coverage = coverage,
        )
    }

    private fun entry(index: Int, m: Map<String, YamlValue>, p: String): Expectation {
        keys(m, p, entryKeys)
        val kinds = listOf("asset", "absent", "componentNote", "component").filter { it in m }
        if (kinds.size != 1) throw ExpectedYamlException(p, "needs exactly one of asset, absent, componentNote, component (has $kinds)")
        if ("asset" !in m) {
            // A componentNote entry may name the class that triggers it (T01 files); checked like an unmapped field.
            val stray = m.keys.filter { it in assetOnlyKeys && !(it == "symbol" && "componentNote" in m) }
            if (stray.isNotEmpty()) throw ExpectedYamlException(p, "keys $stray need an asset")
        }
        val usage = m["usage"]?.let { u ->
            if (u is YamlValue.Seq) u.items.mapIndexed { i, x -> enum<Usage>(x, "$p.usage[$i]") } else listOf(enum<Usage>(u, "$p.usage"))
        }
        val occurrences = m["occurrences"]?.let { o ->
            val om = map(o, "$p.occurrences")
            keys(om, "$p.occurrences", setOf("min", "in"))
            OccurrenceSpec(om["min"]?.let { int(it, "$p.occurrences.min") }, om["in"]?.let { strings(it, "$p.occurrences.in") }.orEmpty())
        }
        val absent = m["absent"]?.let { a ->
            val am = map(a, "$p.absent")
            keys(am, "$p.absent", setOf("rule", "symbol", "asset"))
            val ref = am["asset"]?.let { assetRef(map(it, "$p.absent.asset"), "$p.absent.asset", extraAllowed = true) }
            val symbol = am["symbol"]?.let { str(it, "$p.absent.symbol") }
            if (ref != null && symbol != null) throw ExpectedYamlException("$p.absent", "needs at most one of symbol, asset")
            AbsentSpec(str(req(am, "rule", "$p.absent"), "$p.absent.rule"), symbol, ref)
        }
        val note = m["componentNote"]?.let { n ->
            val nm = map(n, "$p.componentNote")
            keys(nm, "$p.componentNote", setOf("rule", "component"))
            ComponentNoteSpec(str(req(nm, "rule", "$p.componentNote"), "$p.componentNote.rule"), enum(req(nm, "component", "$p.componentNote"), "$p.componentNote.component"))
        }
        val component = m["component"]?.let { c ->
            val cm = map(c, "$p.component")
            keys(cm, "$p.component", setOf("kind", "name", "version", "detectedBy"))
            ComponentSpec(
                enum(req(cm, "kind", "$p.component"), "$p.component.kind"),
                str(req(cm, "name", "$p.component"), "$p.component.name"),
                cm["version"]?.let { str(it, "$p.component.version") },
                cm["detectedBy"]?.let { str(it, "$p.component.detectedBy") },
            )
        }
        val ruleSeverity = m["ruleSeverity"]?.let { r -> map(r, "$p.ruleSeverity").mapValues { (k, v) -> enum<Severity>(v, "$p.ruleSeverity.$k") } }.orEmpty()
        return Expectation(
            index = index,
            case = str(req(m, "case", p), "$p.case"),
            asset = m["asset"]?.let { assetRef(map(it, "$p.asset"), "$p.asset", extraAllowed = false) },
            fields = m["fields"]?.let { map(it, "$p.fields") }.orEmpty(),
            usage = usage,
            owner = m["owner"]?.let { enum<ComponentKind>(it, "$p.owner") },
            minConfidence = m["minConfidence"]?.let { enum<Confidence>(it, "$p.minConfidence") },
            status = m["status"]?.let { enum<Status>(it, "$p.status") },
            quantumStatus = m["quantumStatus"]?.let { enum<QuantumStatus>(it, "$p.quantumStatus") },
            rules = m["rules"]?.let { strings(it, "$p.rules") },
            ruleSeverity = ruleSeverity,
            symbol = m["symbol"]?.let { str(it, "$p.symbol") },
            sameAssetAs = m["sameAssetAs"]?.let { str(it, "$p.sameAssetAs") },
            occurrences = occurrences,
            finding = m["finding"]?.let { str(it, "$p.finding") },
            absent = absent,
            absentRules = m["absentRules"]?.let { strings(it, "$p.absentRules") },
            componentNote = note,
            component = component,
        )
    }

    private fun assetRef(m: Map<String, YamlValue>, p: String, extraAllowed: Boolean): AssetRef {
        if (!extraAllowed) keys(m, p, setOf("type", "name"))
        return AssetRef(enum(req(m, "type", p), "$p.type"), str(req(m, "name", p), "$p.name"), m - setOf("type", "name"))
    }

    // ---- node helpers ----

    private fun keys(m: Map<String, YamlValue>, p: String, allowed: Set<String>) {
        val unknown = m.keys.filterNot { it in allowed }
        if (unknown.isNotEmpty()) throw ExpectedYamlException(p, "unknown key(s) $unknown")
    }

    private fun req(m: Map<String, YamlValue>, key: String, p: String): YamlValue = m[key] ?: throw ExpectedYamlException(p, "missing key '$key'")

    private fun map(v: YamlValue, p: String): Map<String, YamlValue> = (v as? YamlValue.Map)?.entries ?: throw ExpectedYamlException(p, "expected a map")

    private fun seq(v: YamlValue, p: String): List<YamlValue> = (v as? YamlValue.Seq)?.items ?: throw ExpectedYamlException(p, "expected a list")

    fun str(v: YamlValue, p: String): String = (v as? YamlValue.Scalar)?.takeIf { it.tag != "null" }?.text ?: throw ExpectedYamlException(p, "expected a value")

    private fun int(v: YamlValue, p: String): Int = str(v, p).toIntOrNull() ?: throw ExpectedYamlException(p, "expected an integer")

    private fun strings(v: YamlValue, p: String): List<String> = seq(v, p).mapIndexed { i, x -> str(x, "$p[$i]") }

    private inline fun <reified E : Enum<E>> enum(v: YamlValue, p: String): E {
        val s = str(v, p)
        return enumValues<E>().firstOrNull { it.name == s } ?: throw ExpectedYamlException(p, "'$s' is not one of ${enumValues<E>().map { it.name }}")
    }
}
