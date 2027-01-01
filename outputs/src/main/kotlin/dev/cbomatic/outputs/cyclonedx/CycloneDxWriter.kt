package dev.cbomatic.outputs.cyclonedx

import dev.cbomatic.api.BomRefs
import dev.cbomatic.api.Component
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageNotes
import dev.cbomatic.api.Inventory
import dev.cbomatic.api.ScanSubject
import dev.cbomatic.api.UnobservableReason
import dev.cbomatic.api.Usage
import dev.cbomatic.outputs.Utf8Out
import dev.cbomatic.outputs.csv.CsvOutputs
import dev.cbomatic.outputs.csv.Disclaimer
import dev.cbomatic.outputs.csv.OutputContext
import dev.cbomatic.outputs.cyclonedx.CdxAssets.Companion.date
import dev.cbomatic.outputs.cyclonedx.CdxAssets.Companion.hash
import dev.cbomatic.outputs.cyclonedx.CdxAssets.Companion.s
import dev.cbomatic.outputs.cyclonedx.CdxAssets.Companion.strings
import dev.cbomatic.outputs.cyclonedx.CdxProps.Companion.kebab
import dev.cbomatic.outputs.sanitise.Sanitiser
import java.io.OutputStream
import java.util.UUID
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/**
 * The CycloneDX 1.7 CBOM writer (DESIGN §8.2, A.8): own serializer on kotlinx-serialization-json, no CycloneDX library
 * at runtime. Key order inside every object follows the A.8 sample; absent values are omitted, never `null`;
 * `properties` are sorted by name, then value; components by bom-ref (assets first, then the other components);
 * `dependencies` by ref. Quantum findings are properties, never `vulnerabilities` (§7.5). UTF-8, LF, 2-space indent,
 * a final newline.
 */
public object CycloneDxWriter {
    /** File name inside `submission/` (§8.1). */
    public const val FILE_NAME: String = "cbom.cdx.json"

    /** Path relative to the output folder. */
    public const val PATH: String = "${CsvOutputs.SUBMISSION}/$FILE_NAME"

    public const val SPEC_VERSION: String = "1.7"

    /** A.8 component `name` of the PLATFORM component. */
    public const val PLATFORM_NAME: String = "Android platform crypto provider"

    @OptIn(ExperimentalSerializationApi::class)
    private val json = Json {
        prettyPrint = true
        prettyPrintIndent = INDENT
    }

    /**
     * Writes the CBOM to [out]. [random] gives the v4 serial in default mode; `--reproducible` uses the A.8 UUID v5.
     * Components and dependencies are built, encoded and forgotten one at a time: neither the tree nor the text of a
     * CBOM with tens of thousands of assets fits into the 512 MB parent, which writes the outputs after a child crash
     * (§4.4). The text is the one the encoder gives for the whole [document].
     */
    public fun write(ctx: OutputContext, out: OutputStream, random: () -> UUID = { UUID.randomUUID() }): Unit = Utf8Out.write(out) { text ->
        text.append('{')
        Doc(ctx).members(random).forEachIndexed { i, (key, value) ->
            text.append(if (i == 0) "\n" else ",\n").append(INDENT).append(encode(JsonPrimitive(key), "")).append(": ")
            when (value) {
                is Member.One -> text.append(encode(value.element, INDENT))
                is Member.Many -> array(value.elements, text)
            }
        }
        text.append("\n}\n")
    }

    /** The CBOM bytes. */
    public fun write(ctx: OutputContext, random: () -> UUID = { UUID.randomUUID() }): ByteArray = Utf8Out.bytes { write(ctx, it, random) }

    /** The CBOM as one JSON tree (tests compare [write] with its encoding). */
    internal fun document(ctx: OutputContext, random: () -> UUID = { UUID.randomUUID() }): JsonObject = JsonObject(
        Doc(ctx).members(random).associate { (key, value) ->
            key to when (value) {
                is Member.One -> value.element
                is Member.Many -> JsonArray(value.elements.toList())
            }
        },
    )

    /** The encoder's text of [e] nested at [indent]; a string never holds a raw line break, so every `\n` is layout. */
    internal fun encode(e: JsonElement, indent: String): String = json.encodeToString(JsonElement.serializer(), e).replace("\n", "\n$indent")

    private fun array(elements: Sequence<JsonElement>, text: Appendable) {
        var first = true
        elements.forEach { e ->
            text.append(if (first) "[\n" else ",\n").append(INDENT).append(INDENT).append(encode(e, INDENT + INDENT))
            first = false
        }
        if (first) text.append(encode(JsonArray(emptyList()), INDENT)) else text.append('\n').append(INDENT).append(']')
    }

    /** The value of a top-level key: small ones whole, the long arrays element by element. */
    private sealed interface Member {
        class One(val element: JsonElement) : Member
        class Many(val elements: Sequence<JsonElement>) : Member
    }

    private class Doc(private val ctx: OutputContext) {
        private val inv: Inventory = ctx.inventory
        private val kinds: Map<String, ComponentKind> = inv.components.associate { it.ref to it.kind }
        private val assets = CdxAssets { ref -> kinds[ref] ?: ComponentKind.UNATTRIBUTED }
        private val subject: ScanSubject = inv.subject
        private val sdk = subject.sdkSubject
        private val sdkName: String? = sdk?.let { it.name ?: it.packages.joinToString(", ").ifEmpty { null } }
        private val library = subject.library
        private val subjectRef: String = BomRefs.subjectRef(library?.name ?: sdkName ?: subject.appId, subject.fileName, subject.sha256)

        /** The top-level keys in document order. */
        fun members(random: () -> UUID): List<Pair<String, Member>> = listOf(
            "bomFormat" to Member.One(JsonPrimitive("CycloneDX")),
            "specVersion" to Member.One(JsonPrimitive(SPEC_VERSION)),
            "serialNumber" to Member.One(JsonPrimitive(if (ctx.reproducible) CdxSerial.reproducible(inv) else CdxSerial.random(random))),
            "version" to Member.One(JsonPrimitive(1)),
            "metadata" to Member.One(metadata()),
            "components" to Member.Many(
                inv.assets.sortedBy { it.bomRef }.asSequence().map { assets.component(it) } + inv.components.sortedBy { it.ref }.asSequence().map { component(it) },
            ),
            "dependencies" to Member.Many(dependencies()),
            "compositions" to Member.One(
                JsonArray(
                    listOf(
                        buildJsonObject {
                            // A library's list never covers the libraries it needs, so it is never "complete".
                            val complete = inv.coverage.level == CoverageLevel.FULL && inv.subject.library == null
                            put("aggregate", if (complete) "complete" else "incomplete")
                            put("assemblies", strings(listOf(subjectRef)))
                        },
                    ),
                ),
            ),
        )

        // ---- metadata ---------------------------------------------------------------------------------------------

        private fun metadata(): JsonObject = buildJsonObject {
            if (!ctx.reproducible) ctx.timestamp?.let { put("timestamp", date(it)) }
            put("lifecycles", JsonArray(listOf(buildJsonObject { put("phase", "post-build") })))
            put("tools", buildJsonObject { put("components", tools()) })
            ctx.product.author?.let { a -> put("authors", JsonArray(listOf(buildJsonObject { put("name", s(a)) }))) }
            ctx.product.supplier?.let { v -> put("supplier", buildJsonObject { put("name", s(v)) }) }
            put("component", subjectComponent())
            put("properties", metadataProperties())
        }

        private fun tools(): JsonArray {
            val tool = inv.toolInfo
            return JsonArray(
                listOf(
                    buildJsonObject {
                        put("type", "application")
                        put("name", "CBOMatic")
                        put("version", s(tool.version))
                        tool.sha256?.let { h -> hash(h)?.let { put("hashes", JsonArray(listOf(it))) } }
                    },
                    data("CBOMatic rule pack ${s(tool.rulePack.id)}", s(tool.rulePack.version)),
                    data("CBOMatic pin-db", tool.pinDbDate.toString()),
                    data("CycloneDX cryptography-defs.json", tool.registryLastUpdated.toString()),
                ),
            )
        }

        private fun data(name: String, version: String) = buildJsonObject {
            put("type", "data")
            put("name", name)
            put("version", version)
        }

        /** The scanned artefact, or the SDK in SDK-in-host mode (§8.2, A.8), with per-entry hash children (§6.3). */
        private fun subjectComponent(): JsonObject {
            val prov = subject.provenance
            val props = CdxProps()
            // C17: the key size notes are in the CBOM, as no asset in it shows the values. H08b: the notes about React
            // Native code too, as no asset shows the calls that are missing.
            inv.coverage.signals.filter { library == null && (it.code in CoverageNotes.KEY_SIZE_CODES || it.code.startsWith(CoverageNotes.HERMES)) }
                .forEach { props.dc("coverageSignal:${it.code}", s(it.detail)) }
            prov.signerCerts.forEach { props.dc("signerCert:${kebab(it.role)}", s(it.sha256)) }
            val appSigning = prov.appSigningCertSha256
            if (library != null) {
                // No signer, app-signing, host-app or permission fields: they belong to the app that uses the library.
                props.dc("nameSource", library.nameSource)
                props.dc("versionSource", library.versionSource)
                // The app vendor may get only this file: it says itself what was not checked and why coverage is lower.
                props.dc("scope", "${CoverageNotes.LIBRARY_SCANNED} ${CoverageNotes.LIBRARY_NOT_CHECKED}")
                if (library.version == null) library.codeVersion?.let { props.dc("versionTextInCode", s(it)) }
                CoverageNotes.rsaFirst(inv.coverage.signals).forEach { props.dc("coverageSignal:${it.code}", s(it.detail)) }
            } else if (appSigning != null) {
                props.dc(APP_SIGNING, s(appSigning))
                props.dc("provenance:$APP_SIGNING", "declared")
            } else {
                props.unobservable(APP_SIGNING, UnobservableReason.NOT_IN_ARTEFACT)
            }
            if (sdk != null) {
                if (sdk.packages.isNotEmpty()) props.dc("subjectPackages", sdk.packages.joinToString(",") { s(it) })
                subject.appId?.let { props.dc("hostAppId", s(it)) }
                appVersion()?.let { props.dc("hostVersion", it) }
            }
            return buildJsonObject {
                put("type", if (sdk != null || library != null) "library" else "application")
                put("bom-ref", subjectRef)
                put("name", s(library?.name ?: sdkName ?: subject.appId ?: subject.fileName))
                val version = when {
                    library != null -> library.version?.let { s(it) }
                    sdk != null -> sdk.version?.let { s(it) }
                    else -> appVersion()
                }
                version?.let { put("version", it) }
                purl()?.let { (group, purl) ->
                    put("group", group)
                    put("purl", purl)
                }
                hash(subject.sha256)?.let { put("hashes", JsonArray(listOf(it))) }
                val children = prov.entryHashes.mapNotNull { (path, sha) ->
                    hash(sha)?.let { h ->
                        buildJsonObject {
                            put("type", "file")
                            put("bom-ref", BomRefs.fileRef(path))
                            put("name", s(path))
                            put("hashes", JsonArray(listOf(h)))
                        }
                    }
                }
                if (children.isNotEmpty()) put("components", JsonArray(children))
                if (!props.isEmpty()) put("properties", props.json())
            }
        }

        /**
         * Maven group and `pkg:maven/...` of a library, only when group, name and version all come from one accepted
         * `pom.properties`. Text that would need escaping in a purl gives none.
         */
        private fun purl(): Pair<String, String>? {
            val l = library ?: return null
            val group = l.group ?: return null
            val version = l.version ?: return null
            if (listOf(group, l.name, version).any { !MAVEN_PART.matches(it) }) return null
            return group to "pkg:maven/$group/${l.name}@$version"
        }

        /** `versionName (versionCode)`; either part alone when the other is unknown. */
        private fun appVersion(): String? =
            listOfNotNull(subject.versionName?.let { s(it) }, subject.versionCode?.let { "($it)" }).joinToString(" ").ifEmpty { null }

        /** §8.2: always present; `anomalousInput` only with `--force-anomalous`. */
        private fun metadataProperties(): JsonArray {
            val run = inv.runInfo
            val pack = inv.toolInfo.rulePack
            val props = CdxProps()
            props.dc("artefactRole", s(subject.provenance.artefactRole))
            props.dc("codeBytesShare", Disclaimer.share(inv))
            props.dc("coverageLevel", inv.coverage.level.name)
            props.dc("deterministic", run.deterministic.toString())
            props.dc("disclaimer", Sanitiser.terminalText(Disclaimer.text(ctx)))
            props.dc("evaluationDate", run.asOf.toString())
            props.dc("identityScheme", inv.toolInfo.identityScheme.toString())
            props.dc("nonDefaultOptions", Disclaimer.nonDefault(inv).let { s(it) })
            props.dc("rulePack", if (pack.custom) CUSTOM_POLICY else "${s(pack.id)} ${s(pack.version)} ${pack.date}")
            props.dc("scanComplete", run.scanComplete.toString())
            props.dc("supplementSha256", run.supplementSha256?.let { s(it) } ?: NONE)
            if (ctx.anomalousInput) props.dc("anomalousInput", "true")
            return props.json()
        }

        // ---- other components -------------------------------------------------------------------------------------

        /** A.8: every non-asset component is a `library`; callers carry `cbomatic:owner` like the others. */
        private fun component(c: Component): JsonObject {
            val props = CdxProps()
            props.dc("owner", c.kind.name)
            if (c.capabilities.isNotEmpty()) props.dc("capabilities", c.capabilities.joinToString("; ") { s(it) })
            if (c.kind == ComponentKind.PROTECTOR) props.unobservable("crypto", UnobservableReason.PROTECTOR_INTERNAL)
            inv.componentNotes.filter { it.componentRef == c.ref }.forEach { n ->
                props.dc("finding:${s(n.hit.ruleId)}", "${n.hit.severity.name}: ${s(n.hit.message)}")
            }
            return buildJsonObject {
                put("type", "library")
                put("bom-ref", c.ref)
                put("name", if (c.kind == ComponentKind.PLATFORM) PLATFORM_NAME else s(c.name))
                c.version?.let { put("version", s(it)) }
                c.purl?.let { put("purl", s(it)) }
                put("properties", props.json())
            }
        }

        // ---- dependencies -----------------------------------------------------------------------------------------

        /**
         * One entry for every component and asset, sorted by ref (A.8): the subject depends on its components; callers
         * (APP, SDK_UNDER_ANALYSIS, UNATTRIBUTED, DYNAMIC_LOAD_CANDIDATE) get `dependsOn` with the assets they use
         * (CALLED/CONFIG); implementers (LIBRARY, NATIVE_LIB, PROTECTOR, PLATFORM) get `provides` with the existing
         * assets they carry; assets and per-entry files get an empty entry.
         */
        private fun dependencies(): Sequence<JsonObject> {
            val none = { ref: String -> dep(ref, null, emptyList()) }
            val entries = sortedMapOf<String, (String) -> JsonObject>()
            entries[subjectRef] = { dep(it, DEPENDS_ON, inv.components.map { c -> c.ref }) }
            subject.provenance.entryHashes.keys.forEach { entries[BomRefs.fileRef(it)] = none }
            inv.components.forEach { c -> entries[c.ref] = { dependency(c) } }
            inv.assets.forEach { entries[it.bomRef] = none }
            return entries.asSequence().map { (ref, entry) -> entry(ref) }
        }

        private fun dependency(c: Component): JsonObject {
            return dep(c.ref, if (c.kind in CALLERS) DEPENDS_ON else PROVIDES, assetsOf[c.ref].orEmpty())
        }

        /**
         * The assets each component uses (callers: not those it only contains) or provides. Built once: with the asset
         * and the component cap (A.5) both full, a search per component would look at 500 million assets.
         */
        private val assetsOf: Map<String, List<String>> by lazy {
            val out = HashMap<String, MutableList<String>>()
            for (a in inv.assets) {
                a.occurrences.asSequence().filter { o -> kinds[o.componentRef] !in CALLERS || o.usage != Usage.CAPABILITY }
                    .map { it.componentRef }.distinct().forEach { out.getOrPut(it) { mutableListOf() } += a.bomRef }
            }
            out
        }

        private fun dep(ref: String, key: String?, refs: List<String>) = buildJsonObject {
            put("ref", ref)
            if (key != null) put(key, strings(refs.distinct().sorted()))
        }
    }

    private val MAVEN_PART = Regex("[A-Za-z0-9][A-Za-z0-9._-]{0,199}")
    private const val INDENT = "  "
    private const val APP_SIGNING = "appSigningCertSha256"
    private const val CUSTOM_POLICY = "custom policy"
    private const val NONE = "none"
    private const val DEPENDS_ON = "dependsOn"
    private const val PROVIDES = "provides"
    private val CALLERS = setOf(ComponentKind.APP, ComponentKind.SDK_UNDER_ANALYSIS, ComponentKind.UNATTRIBUTED, ComponentKind.DYNAMIC_LOAD_CANDIDATE)
}
