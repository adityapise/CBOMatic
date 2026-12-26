package dev.cbomatic.tools.corpus

import dev.cbomatic.api.AssetType
import dev.cbomatic.api.BomRefs
import dev.cbomatic.tools.iana.Csv
import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** One rule hit of `internal/findings.csv`. */
internal data class Hit(val bomRef: String, val asset: String, val severity: String, val ruleId: String, val owner: String, val evidence: String) {
    val key: Pair<String, String> get() = bomRef to ruleId
    val mediumOrAbove: Boolean get() = severity in MEDIUM_UP

    private companion object {
        val MEDIUM_UP = setOf("CRITICAL", "HIGH", "MEDIUM")
    }
}

internal data class CbomAsset(val bomRef: String, val name: String, val primitive: String?)

internal data class Signal(val code: String, val detail: String, val affects: String?)

/** What the corpus tools read of one scan's output folder. */
internal data class ScanOutput(
    val fileName: String,
    val sha256: String,
    val exitCode: Int,
    val level: String,
    val codeShare: String,
    val signals: List<Signal>,
    /** Versions of `summary.json` `tool`, in file order. */
    val tool: Map<String, String>,
    val asOf: String,
    val hits: List<Hit>,
    val assets: List<CbomAsset>,
) {
    companion object {
        fun load(dir: Path): ScanOutput {
            val summary = json(dir.resolve("internal").resolve("summary.json"))
            val input = summary.obj("input")
            val coverage = summary.obj("coverage")
            return ScanOutput(
                fileName = input.text("fileName"),
                sha256 = input.text("sha256"),
                exitCode = summary.obj("exit").text("code").toInt(),
                level = coverage.text("level"),
                codeShare = coverage.text("codeBytesShare"),
                signals = coverage.getValue("signals").jsonArray.map { it.jsonObject }.map { Signal(it.text("code"), it.text("detail"), it.optional("affects")) },
                tool = summary.obj("tool").mapValues { it.value.jsonPrimitive.content },
                asOf = summary.obj("run").text("asOf"),
                hits = hits(Files.readString(dir.resolve("internal").resolve("findings.csv"))),
                assets = assets(json(dir.resolve("submission").resolve("cbom.cdx.json"))),
            )
        }

        /** Rule hits only: rows without a bomRef (unknown signing blocks, "no rule hits") and footnotes are left out. */
        fun hits(csv: String): List<Hit> {
            val rows = Csv.parse(csv).dropWhile { it.first() != "bomRef" }
            val head = requireNotNull(rows.firstOrNull()) { "findings.csv has no header row" }
            fun column(name: String): Int = head.indexOf(name).also { require(it >= 0) { "findings.csv has no column '$name'" } }
            val columns = listOf("bomRef", "Asset name", "Severity", "Rule ID", "Owner", "Evidence").map { column(it) }
            return rows.drop(1).filter { it.size == head.size }.map { r -> columns.map { r[it] } }.filter { it[0].isNotEmpty() && it[3].isNotEmpty() }
                .map { Hit(it[0], it[1], it[2], it[3], it[4], it[5]) }
        }

        private fun assets(cbom: JsonObject): List<CbomAsset> = cbom.getValue("components").jsonArray.map { it.jsonObject }
            .filter { "cryptoProperties" in it }
            .map { CbomAsset(it.text("bom-ref"), it.text("name"), (it.obj("cryptoProperties")["algorithmProperties"] as? JsonObject)?.optional("primitive")) }

        private fun json(file: Path): JsonObject = Json.parseToJsonElement(Files.readString(file)).jsonObject

        private fun JsonObject.obj(key: String): JsonObject = getValue(key).jsonObject

        private fun JsonObject.text(key: String): String = getValue(key).jsonPrimitive.content

        private fun JsonObject.optional(key: String): String? = this[key]?.takeIf { it !is JsonNull }?.let { it as? JsonPrimitive }?.contentOrNull
    }
}

/** One asset entry of `corpus/labels/<id>.expected.yaml` (A.11 format without `case` and `symbol`). */
internal data class Label(val type: AssetType, val name: String, val primitive: String?, val stack: String?) {
    /** Type and name, as in the zoo test, plus the two fields that tell assets of the same name apart. */
    fun matches(asset: CbomAsset): Boolean {
        val (prefix, slug) = asset.bomRef.split(':')
        return prefix == BomRefs.prefix(type) && when {
            name == RUNTIME -> slug == "runtime" && (primitive == null || primitive == asset.primitive)
            type == AssetType.PROTOCOL && stack != null -> slug.startsWith(BomRefs.slug("$name $stack", ""))
            else -> asset.name.equals(name, ignoreCase = true)
        }
    }

    val text: String get() = "$name${(if (type == AssetType.PROTOCOL) stack else primitive)?.let { " ($it)" }.orEmpty()}"

    private companion object {
        const val RUNTIME = "<runtime>"
    }
}

/**
 * `corpus/labels/<id>.expected.yaml`: expected assets, rules that must not hit anywhere, coverage level, and [reviewed]
 * (who checked the pre-filled file against the source, and when; null while the review is pending).
 */
internal data class LabelFile(
    val artefact: String,
    val sha256: String,
    val level: String?,
    val labels: List<Label>,
    val absentRules: List<String>,
    val reviewed: String? = null,
) {
    companion object {
        fun load(file: Path): LabelFile {
            val at = file.fileName.toString()
            val root = CorpusYaml.map(CorpusYaml.load(file), at)
            require(root["schemaVersion"] == 1) { "$at: only schemaVersion 1 is known" }
            val entries = CorpusYaml.list(root["expect"], "$at expect").mapIndexed { i, e -> "$at expect[$i]" to CorpusYaml.map(e, "$at expect[$i]") }
            entries.forEach { (here, e) -> require("case" !in e && "symbol" !in e) { "$here: corpus labels have no case or symbol" } }
            val (absent, assets) = entries.partition { "absent" in it.second }
            return LabelFile(
                artefact = root["artefact"].toString(),
                sha256 = root["sha256"].toString(),
                level = (root["coverage"] as? Map<*, *>)?.get("level")?.toString(),
                labels = assets.map { (here, e) -> label(e, here) },
                absentRules = absent.map { (here, e) -> CorpusYaml.map(e["absent"], "$here.absent")["rule"].toString() },
                reviewed = root["reviewed"]?.toString()?.ifBlank { null },
            )
        }

        private fun label(entry: Map<*, *>, at: String): Label {
            val asset = CorpusYaml.map(entry["asset"], "$at.asset")
            val type = requireNotNull(AssetType.entries.firstOrNull { it.name == asset["type"] }) { "$at: unknown asset type" }
            val fields = entry["fields"] as? Map<*, *>
            return Label(type, asset["name"].toString(), fields?.get("primitive")?.toString(), fields?.get("stack")?.toString())
        }
    }
}
