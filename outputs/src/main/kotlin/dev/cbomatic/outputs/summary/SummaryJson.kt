package dev.cbomatic.outputs.summary

import dev.cbomatic.api.CodeMeanings
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.Inventory
import dev.cbomatic.api.RunExit
import dev.cbomatic.api.exit
import dev.cbomatic.outputs.csv.Disclaimer
import dev.cbomatic.outputs.csv.OutputContext
import dev.cbomatic.outputs.cyclonedx.CdxAssets.Companion.date
import dev.cbomatic.outputs.report.RsaText
import dev.cbomatic.outputs.report.ScanCounts
import dev.cbomatic.outputs.csv.Words
import dev.cbomatic.outputs.sanitise.Sanitiser
import java.util.Locale
import java.util.SortedMap
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put

/**
 * `internal/summary.json` (DESIGN §8.9, A.9): UTF-8, LF, 2-space indent, keys in the A.9 order, every enum key
 * present. With `--reproducible` `timestamp` is `null` and `durationsMs` is absent (§8.10).
 */
public object SummaryJson {
    public const val PATH: String = "internal/summary.json"
    public const val SCHEMA_VERSION: Int = 1

    /**
     * Options left out of `run.effectiveOptions`: they differ between runs of the same scan (`--jobs 1` and `--jobs 4`
     * must give byte-identical outputs, §8.10) or hold local paths (§8.10 rule 4).
     */
    public val RUN_LOCAL_OPTIONS: Set<String> = setOf("output", "temp-dir", "jobs", "force", "quiet", "verbose")

    /** Options whose value is a local file: only the file name is written. */
    public val PATH_OPTIONS: Set<String> = setOf("policy", "supplement")

    private const val WARNING_CODE_LENGTH = 8
    private val warningCode = Regex("^CBM-[EW][0-9]{3}")

    @OptIn(ExperimentalSerializationApi::class)
    private val json = Json {
        prettyPrint = true
        prettyPrintIndent = "  "
    }

    /** The encoded file; [outputs] are the paths written in this run, [durationsMs] null in reproducible mode. */
    public fun write(ctx: OutputContext, outputs: List<String>, durationsMs: SortedMap<String, Long>?): ByteArray =
        (json.encodeToString(JsonObject.serializer(), document(ctx, outputs, durationsMs)) + "\n").toByteArray(Charsets.UTF_8)

    /** The JSON tree. */
    public fun document(ctx: OutputContext, outputs: List<String>, durationsMs: SortedMap<String, Long>?): JsonObject {
        val inv = ctx.inventory
        val counts = ScanCounts(inv)
        return buildJsonObject {
            put("schemaVersion", SCHEMA_VERSION)
            put("tool", tool(inv))
            put("input", input(inv))
            put("run", run(ctx))
            put("coverage", coverage(inv))
            put("counts", counts(counts))
            put("topActions", JsonArray(counts.topActions(ctx.topActions).map { t ->
                buildJsonObject {
                    put("ruleId", s(t.hit.ruleId))
                    put("severity", t.hit.severity.name)
                    put("bomRef", s(t.bomRef))
                    put("asset", s(counts.nameOf(t.bomRef)))
                    put("whatToDo", s(t.hit.whatToDo))
                }
            }))
            put("exit", exit(inv.exit))
            put("warnings", warnings(warningCodes(inv.runInfo.warnings), Words.of(inv)))
            put("diagnostics", JsonArray(inv.diagnostics.map { diagnostic(it.analyzer, it.code, it.status, it.affectedFiles, Words.of(inv)) }))
            put("outputs", strings(outputs.sorted()))
            if (!ctx.reproducible && durationsMs != null) {
                put("durationsMs", buildJsonObject { DURATION_KEYS.forEach { k -> put(k, durationsMs[k] ?: 0L) } })
            }
        }
    }

    /**
     * A finished run's [summary] when `scan.log` or the bundle zip could not be written (§4.5): the final [exit], the
     * [warning] code, and one diagnostics entry whose `affectedFiles` names the missing files of [exit]. Everything
     * else, and the key order, stays. A second call replaces what the first one added.
     */
    public fun withMissingOutputs(summary: ByteArray, exit: RunExit, warning: String): ByteArray {
        val root = json.parseToJsonElement(summary.toString(Charsets.UTF_8)).jsonObject
        val codes = root.getValue("warnings").jsonArray.map(::codeOf)
        val others = root.getValue("diagnostics").jsonArray.filter { codeOf(it) != warning }
        val changed = mapOf(
            "exit" to exit(exit),
            "warnings" to warnings((codes + warning).distinct().sorted(), Words(exit.library)),
            "diagnostics" to JsonArray(others + diagnostic("cli", warning, DiagnosticStatus.FAILED, exit.missing, Words(exit.library))),
        )
        return (json.encodeToString(JsonObject.serializer(), JsonObject(root + changed)) + "\n").toByteArray(Charsets.UTF_8)
    }

    private fun codeOf(entry: JsonElement): String = entry.jsonObject.getValue("code").jsonPrimitive.content

    private fun exit(e: RunExit) = buildJsonObject {
        put("code", e.code)
        put("meaning", Sanitiser.terminalText(e.meaning.text))
        put("reasons", strings(e.reasons))
    }

    private fun warnings(codes: List<String>, words: Words) = JsonArray(codes.map { buildJsonObject { code(it, words) } })

    private fun diagnostic(analyzer: String, code: String, status: DiagnosticStatus, files: List<String>, words: Words) = buildJsonObject {
        put("analyzer", s(analyzer))
        code(code, words)
        put("status", status.name)
        put("affectedFiles", strings(files))
    }

    /** `code`, and next to it its `meaning`. */
    private fun JsonObjectBuilder.code(code: String, words: Words) {
        put("code", s(code))
        CodeMeanings.find(code)?.let { put("meaning", words.worded(it.text)) }
    }

    /** Distinct `CBM-…` codes of the warning lines, sorted (A.9 lists codes and meanings; the details are in the report). */
    public fun warningCodes(lines: List<String>): List<String> =
        lines.mapNotNull { warningCode.find(it)?.value?.take(WARNING_CODE_LENGTH) }.distinct().sorted()

    private val DURATION_KEYS = listOf("total", "ingest", "analyzers", "writers")

    private fun tool(inv: Inventory) = buildJsonObject {
        val t = inv.toolInfo
        put("version", s(t.version))
        put("rulePack", s(rulePack(inv)))
        put("rulePackDate", t.rulePack.date.toString())
        put("pinDbDate", t.pinDbDate.toString())
        put("registryLastUpdated", t.registryLastUpdated.toString())
        put("identityScheme", t.identityScheme)
    }

    /** `default 2027.04.0`, or `custom policy` (§8.2). */
    public fun rulePack(inv: Inventory): String =
        if (inv.toolInfo.rulePack.custom) CUSTOM else "${inv.toolInfo.rulePack.id} ${inv.toolInfo.rulePack.version}"

    private fun input(inv: Inventory) = buildJsonObject {
        val sub = inv.subject
        put("fileName", s(sub.fileName))
        put("sha256", s(sub.sha256))
        put("kind", sub.kind.id.uppercase(Locale.ROOT))
        put("appId", sub.appId?.let { s(it) })
        put("versionName", sub.versionName?.let { s(it) })
        put("versionCode", sub.versionCode)
        put("artefactRole", s(sub.provenance.artefactRole))
        // Installed split set (§4.6): every piece with its own SHA-256; `sha256` above is the set's hash.
        if (sub.kind == InputKind.SPLIT_SET) {
            val pieces = sub.provenance.entryHashes.map { (name, sha) ->
                buildJsonObject {
                    put("name", s(name))
                    put("sha256", s(sha))
                }
            }
            put("pieces", JsonArray(pieces))
        }
    }

    private fun run(ctx: OutputContext) = buildJsonObject {
        val r = ctx.inventory.runInfo
        if (ctx.reproducible || ctx.timestamp == null) put("timestamp", JsonNull) else put("timestamp", date(ctx.timestamp))
        put("asOf", r.asOf.toString())
        put("reproducible", ctx.reproducible)
        put("deterministic", r.deterministic)
        put("scanComplete", r.scanComplete)
        put("effectiveOptions", buildJsonObject { effectiveOptions(r.effectiveOptions).forEach { (k, v) -> put(s(k), s(v)) } })
        put("nonDefaultOptions", strings(r.nonDefaultOptions))
        put("supplementSha256", r.supplementSha256?.let { s(it) })
        put("customPolicy", ctx.inventory.toolInfo.rulePack.custom)
    }

    /** [RUN_LOCAL_OPTIONS] removed; [PATH_OPTIONS] reduced to their file name. */
    public fun effectiveOptions(all: SortedMap<String, String>): SortedMap<String, String> =
        all.filterKeys { it !in RUN_LOCAL_OPTIONS }
            .mapValues { (k, v) -> if (k in PATH_OPTIONS && v != "default") fileName(v) else v }
            .toSortedMap()

    private fun fileName(v: String): String = v.substringAfterLast('/').substringAfterLast('\\')

    private fun coverage(inv: Inventory) = buildJsonObject {
        val c = inv.coverage
        put("level", c.level.name)
        put("codeBytesShare", Disclaimer.share(inv))
        put("codeBytesAnalysed", c.codeBytesAnalysed)
        put("codeBytesTotal", c.codeBytesTotal)
        put("signals", JsonArray(c.signals.map { sig ->
            buildJsonObject {
                put("code", s(sig.code))
                put("detail", s(sig.detail))
                put("affects", sig.affects?.name)
            }
        }))
    }

    private fun counts(c: ScanCounts) = buildJsonObject {
        put("assets", c.counted.size)
        put("byStatus", buildJsonObject { c.byStatus.forEach { (k, v) -> put(k.name, v) } })
        put("byQuantumStatus", buildJsonObject { c.byQuantumStatus.forEach { (k, v) -> put(k.name, v) } })
        put("bySeverity", buildJsonObject { c.bySeverity.forEach { (k, v) -> put(k.name, v) } })
        put("byVendorAction", buildJsonObject { c.byVendorAction.forEach { (k, v) -> put(k.label, v) } })
        put("byGroup", buildJsonObject { c.byGroup.forEach { (k, v) -> put(k.layoutName.lowercase(Locale.ROOT), v) } })
        put("capabilities", c.capabilities.size)
        put("componentNotes", c.notes.size)
        put("protectorFindings", c.protectorFindings)
        put("rsaToday", buildJsonObject { RsaText.counts(c).forEach { (k, v) -> put(k, v) } })
    }

    private fun s(v: String): String = Sanitiser.json(v)

    private fun strings(values: List<String>) = JsonArray(values.map { JsonPrimitive(s(it)) })

    private const val CUSTOM = "custom policy"
}
