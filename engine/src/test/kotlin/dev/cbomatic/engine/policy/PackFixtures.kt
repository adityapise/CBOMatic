package dev.cbomatic.engine.policy

import dev.cbomatic.api.ActionOwner
import dev.cbomatic.api.AlgorithmProps
import dev.cbomatic.api.Asset
import dev.cbomatic.api.AssetType
import dev.cbomatic.api.Component
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.CryptoProps
import dev.cbomatic.api.FieldPath
import dev.cbomatic.api.Location
import dev.cbomatic.api.Occurrence
import dev.cbomatic.api.Provenance
import dev.cbomatic.api.QuantumStatus
import dev.cbomatic.api.RelationKind
import dev.cbomatic.api.RuleDeadline
import dev.cbomatic.api.RuleHit
import dev.cbomatic.api.Severity
import dev.cbomatic.api.Status
import dev.cbomatic.api.Usage
import dev.cbomatic.engine.config.SafeYaml
import dev.cbomatic.engine.merge.ComponentFacts
import dev.cbomatic.engine.merge.InputFacts
import dev.cbomatic.engine.merge.MergedAsset
import dev.cbomatic.engine.merge.ProofPlaces
import dev.cbomatic.engine.merge.RsaProof
import java.nio.file.Files
import java.nio.file.Path
import java.time.LocalDate
import kotlin.io.path.extension
import kotlin.io.path.name
import kotlin.io.path.nameWithoutExtension
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * Per-rule test files (A.4 "Per-rule tests"): `src/test/resources/policy/<RULE-ID>.yaml` with two lists `hit:` and
 * `noHit:`. Each case:
 * ```
 * - case: "short description"
 *   asset: { type: ALGORITHM, props: { base: AES, mode: ecb, keySize: 128 }, usage: CALLED, owner: APP, analyzer: dex }
 *   related: [ { ref: k, type: KEY, props: {...}, relations: { ALGORITHM: [a] } } ]   # optional extra assets
 *   input: { minSdk: 21, janus: true }                                                 # optional InputFacts
 *   component: { library: openssl, version: 1.1.1w, markers: [] }                      # componentNote rules
 *   asOf: 2027-04-16                                                                   # optional
 *   expect: { status: WEAK_NOW, quantumStatus: QUANTUM_VULNERABLE, severity: HIGH, actionOwner: vendor-now,
 *             messageContains: "...", sourceContains: "..." }                          # optional, hit cases only
 * ```
 * `props` are Appendix C fields (JSON names, kebab-case enum values) laid over per-type defaults.
 */
object PackFixtures {
    const val SUBJECT = "subject"
    val DEFAULT_AS_OF: LocalDate = LocalDate.parse("2027-04-16")
    val pack: LoadedPack by lazy { RuleYamlLoader.bundled() }

    private val json = Json {
        ignoreUnknownKeys = false
        explicitNulls = false
    }

    data class Case(val rule: String, val list: String, val index: Int, val spec: JsonObject) {
        val name: String get() = "$rule $list[$index] ${(spec["case"] as? JsonPrimitive)?.content.orEmpty()}"
    }

    /** One fixture run: the subject asset after policy, the component notes, and the rule that was tested. */
    data class Outcome(val rule: Rule, val subject: Asset?, val notes: List<String>, val noteHits: List<RuleHit>, val deadlines: List<RuleDeadline>) {
        /** Whether [rule] fired on this case (for an annotation: whether any hit carries its source). */
        val fired: Boolean
            get() = when (rule.kind) {
                RuleKind.ASSET -> subject?.ruleHits?.any { it.ruleId == rule.id } == true
                RuleKind.COMPONENT_NOTE -> rule.id in notes
                RuleKind.ANNOTATION -> subject?.ruleHits?.any { h -> rule.sources.any { it in h.sources } } == true
            }

        val hit: RuleHit?
            get() = subject?.ruleHits?.firstOrNull { it.ruleId == rule.id } ?: noteHits.firstOrNull { it.ruleId == rule.id }
    }

    fun dir(): Path = Path.of(requireNotNull(PackFixtures::class.java.getResource("/policy")).toURI())

    fun files(): List<Path> = Files.list(dir()).use { s -> s.filter { it.extension == "yaml" }.sorted().toList() }

    fun load(file: Path): Map<String, List<JsonObject>> {
        val root = RuleYamlLoader.toJson(SafeYaml.load(Files.readAllBytes(file), file.name)) as JsonObject
        require(root.keys.all { it in setOf("hit", "noHit") }) { "${file.name}: only hit: and noHit: are allowed" }
        return listOf("hit", "noHit").associateWith { k -> (root[k] as? JsonArray)?.map { it.jsonObject }.orEmpty() }
    }

    fun cases(): List<Case> = files().flatMap { f ->
        load(f).flatMap { (list, items) -> items.mapIndexed { i, spec -> Case(f.nameWithoutExtension, list, i, spec) } }
    }

    fun rule(id: String): Rule = requireNotNull(pack.pack.rules.firstOrNull { it.id == id }) { "no rule $id in the default pack" }

    /** Runs the default pack on one case. [usageOverride] replaces the usage of every occurrence. */
    fun run(case: Case, usageOverride: Usage? = null, loaded: LoadedPack = pack): Outcome {
        val spec = case.spec
        unknown(spec, setOf("case", "asset", "related", "input", "component", "asOf", "expect"))
        val asOf = (spec["asOf"] as? JsonPrimitive)?.content?.let { LocalDate.parse(it) } ?: DEFAULT_AS_OF
        val assets = listOfNotNull(spec["asset"]?.let { asset(it.jsonObject, SUBJECT, usageOverride) }) +
            (spec["related"] as? JsonArray).orEmpty().map { r -> asset(r.jsonObject, null, usageOverride) }
        val components = ComponentKind.entries.map { k ->
            ComponentFacts(Component(componentRef(k), k, k.name.lowercase(), null, null, "android", emptyList()), null, emptyList())
        } + listOfNotNull(spec["component"]?.let { component(it.jsonObject) })
        val result = PolicyEngine(loaded, asOf).evaluate(assets, components, input(spec["input"] as? JsonObject))
        val subject = result.assets.firstOrNull { it.bomRef == SUBJECT }
        val notes = result.componentNotes.filter { it.componentRef == FIXTURE_COMPONENT }
        return Outcome(rule(case.rule), subject, notes.map { it.hit.ruleId }, notes.map { it.hit }, loaded.inOrder(result.deadlines))
    }

    /** Checks the optional `expect:` block of a hit case; returns the problems found. */
    fun check(case: Case, o: Outcome): List<String> {
        val e = case.spec["expect"] as? JsonObject ?: return emptyList()
        unknown(e, setOf("status", "quantumStatus", "severity", "actionOwner", "messageContains", "sourceContains", "inheritedFrom"))
        val problems = mutableListOf<String>()
        fun expect(what: String, want: String, actual: String?) {
            if (actual != want) problems += "$what: expected <$want>, actual <$actual>"
        }
        e["status"]?.let { expect("status", Status.valueOf(it.jsonPrimitive.content).name, o.subject?.status?.name) }
        e["quantumStatus"]?.let { expect("quantumStatus", QuantumStatus.valueOf(it.jsonPrimitive.content).name, o.subject?.quantumStatus?.name) }
        e["severity"]?.let { expect("severity", Severity.valueOf(it.jsonPrimitive.content).name, o.hit?.severity?.name) }
        e["actionOwner"]?.let { w -> expect("actionOwner", owner(w.jsonPrimitive.content).name, o.hit?.actionOwner?.name) }
        e["inheritedFrom"]?.let { expect("inheritedFrom", it.jsonPrimitive.content, o.subject?.statusInheritedFrom) }
        e["messageContains"]?.let { w -> if (o.hit?.message?.contains(w.jsonPrimitive.content) != true) problems += "message <${o.hit?.message}> lacks <${w.jsonPrimitive.content}>" }
        e["sourceContains"]?.let { w ->
            val all = o.subject?.ruleHits.orEmpty().flatMap { it.sources }
            if (all.none { it.contains(w.jsonPrimitive.content) }) problems += "no source contains <${w.jsonPrimitive.content}>: $all"
        }
        return problems
    }

    // ---- builders ---------------------------------------------------------------------------------------------------

    private const val FIXTURE_COMPONENT = "c:fixture"

    fun componentRef(k: ComponentKind): String = "c:${k.name.lowercase()}"

    private fun owner(text: String): ActionOwner = ActionOwner.entries.single { it.name.replace('_', '-').equals(text, ignoreCase = true) }

    private fun asset(o: JsonObject, defaultRef: String?, usageOverride: Usage?): MergedAsset {
        unknown(o, setOf("ref", "type", "props", "usage", "owner", "analyzer", "relations", "provenanceConflict", "occurrences", "textInput", "privateKey"))
        val type = AssetType.valueOf(o.getValue("type").jsonPrimitive.content)
        val ref = (o["ref"] as? JsonPrimitive)?.content ?: requireNotNull(defaultRef) { "a related asset needs ref:" }
        val props = json.decodeFromJsonElement(CryptoProps.serializer(), JsonObject(defaults(type) + (o["props"] as? JsonObject).orEmpty()))
        val usage = usageOverride ?: (o["usage"] as? JsonPrimitive)?.let { Usage.valueOf(it.content) } ?: Usage.CALLED
        val analyzer = (o["analyzer"] as? JsonPrimitive)?.content ?: "dex"
        val owners = (o["owner"] as? JsonPrimitive)?.let { listOf(it.content) }
            ?: (o["occurrences"] as? JsonArray)?.map { it.jsonPrimitive.content } ?: listOf(ComponentKind.APP.name)
        val occurrences = owners.mapIndexed { i, k ->
            Occurrence(componentRef(ComponentKind.valueOf(k)), Location("classes.dex", "Lcom/example/C$i;->m()V", i.toLong()), null, emptyList(), analyzer, Confidence.HIGH, usage)
        }
        val relations = (o["relations"] as? JsonObject).orEmpty().entries
            .associate { (k, v) -> RelationKind.valueOf(k) to v.jsonArray.map { it.jsonPrimitive.content } }.toSortedMap()
        val conflict = (o["provenanceConflict"] as? JsonPrimitive)?.boolean == true
        val provenance = if (conflict) sortedMapOf(FieldPath("keySize") to Provenance.CONFLICT) else sortedMapOf()
        fun told(k: String) = (o[k] as? JsonPrimitive)?.boolean == true
        // Every occurrence of a fixture proves what its props and `textInput` / `privateKey` say (F02a).
        val proofs = (props as? AlgorithmProps)?.let { RsaProof.of(it.padding, it.functions, told("textInput"), told("privateKey"), told("modeUnknown")) }.orEmpty()
            .associateWith { ProofPlaces(occurrences, 0) }
        return MergedAsset(ref, "fixture|$ref", type, props, relations, occurrences, 0, ref, provenance, proofs = proofs)
    }

    private fun component(o: JsonObject): ComponentFacts {
        unknown(o, setOf("library", "version", "ecosystem", "markers", "kind"))
        val kind = (o["kind"] as? JsonPrimitive)?.let { ComponentKind.valueOf(it.content) } ?: ComponentKind.LIBRARY
        val library = (o["library"] as? JsonPrimitive)?.content
        val c = Component(FIXTURE_COMPONENT, kind, library ?: "fixture", (o["version"] as? JsonPrimitive)?.content, null,
            (o["ecosystem"] as? JsonPrimitive)?.content ?: "android", emptyList())
        return ComponentFacts(c, library, (o["markers"] as? JsonArray)?.map { it.jsonPrimitive.content }?.sorted().orEmpty())
    }

    private fun input(o: JsonObject?): InputFacts {
        if (o == null) return InputFacts()
        unknown(o, setOf("janus", "debuggable", "minSdk", "v1Only", "v1Sha1Only", "v32HybridPair", "v32Stripped"))
        fun b(k: String) = (o[k] as? JsonPrimitive)?.booleanOrNull
        return InputFacts(
            janus = b("janus") ?: false, debuggable = b("debuggable"), minSdk = (o["minSdk"] as? JsonPrimitive)?.int,
            v1Only = b("v1Only") ?: false, v1Sha1Only = b("v1Sha1Only") ?: false,
            v32HybridPair = b("v32HybridPair") ?: false, v32Stripped = b("v32Stripped") ?: false,
        )
    }

    private fun defaults(type: AssetType): Map<String, JsonElement> {
        fun s(v: String) = JsonPrimitive(v)
        val empty = JsonArray(emptyList())
        return when (type) {
            AssetType.ALGORITHM -> mapOf(
                "kind" to s("algorithm"), "raw" to s("fixture"), "base" to s("UNKNOWN"), "taxonomy" to s("OTHER"), "primitive" to s("unknown"),
                "functions" to empty, "hndl" to s("UNKNOWN"), "flags" to empty,
            )
            AssetType.CERTIFICATE -> mapOf(
                "kind" to s("certificate"), "sha256" to s("0".repeat(64)), "roles" to empty, "caRole" to s("UNKNOWN"), "extensions" to empty,
                "debugSigner" to JsonPrimitive(false), "fromPinDbOnly" to JsonPrimitive(false),
            )
            AssetType.KEY -> mapOf("kind" to s("key"), "keyType" to s("public-key"), "keyKind" to s("embedded"), "privateKeyShipped" to JsonPrimitive(false))
            AssetType.SECRET_KEY -> mapOf(
                "kind" to s("secret"), "algorithm" to s("AES"), "sinkApi" to s("SecretKeySpec.<init>"), "ownerKind" to s("APP"),
                "secret" to JsonObject(mapOf("length" to JsonPrimitive(16), "printable" to JsonPrimitive(false), "entropy" to s("HIGH"))),
            )
            AssetType.KEY_TEMPLATE -> mapOf(
                "kind" to s("keydef"), "sizeSource" to s("observed"), "purposes" to empty, "blockModes" to empty, "paddings" to empty, "digests" to empty,
            )
            AssetType.PIN -> mapOf(
                "kind" to s("pin"), "alg" to s("sha256"), "base64" to s("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="), "hosts" to JsonArray(listOf(s("example.com"))),
                "source" to s("nsc"), "pinSetId" to s("nsc:default:example.com"), "pinSetSize" to JsonPrimitive(2),
            )
            AssetType.PROTOCOL -> mapOf(
                "kind" to s("protocol"), "type" to s("tls"), "stack" to s("platform"), "codeFindings" to empty, "domains" to empty, "appliesToStack" to s("platform"),
            )
        }
    }

    private fun unknown(o: JsonObject, allowed: Set<String>) {
        val bad = o.keys.filter { it !in allowed }
        require(bad.isEmpty()) { "unknown fixture field(s) $bad; allowed: $allowed" }
    }
}
