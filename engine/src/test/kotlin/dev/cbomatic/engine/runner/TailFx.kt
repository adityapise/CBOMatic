package dev.cbomatic.engine.runner

import dev.cbomatic.api.InputKind
import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** Runs [OutputPipelineTail] on collected findings as the child does after a complete scan. */
object TailFx {
    class Written(val result: TailResult, val out: Path) {
        val summary: JsonObject = OutputAsserts.summary(out)
        val cbom: String get() = Files.readString(out.resolve("submission").resolve("cbom.cdx.json"))
        val report: String get() = Files.readString(out.resolve("internal").resolve("report.md"))

        /** `<code>: <detail>` of every coverage signal. */
        val signals: List<String>
            get() = summary.getValue("coverage").jsonObject.getValue("signals").jsonArray.map { it.jsonObject }.map { "${text(it, "code")}: ${text(it, "detail")}" }

        /** `<code> <status>` of every diagnostic. */
        val diagnostics: List<String>
            get() = summary.getValue("diagnostics").jsonArray.map { it.jsonObject }.map { "${text(it, "code")} ${text(it, "status")}" }

        private fun text(o: JsonObject, key: String): String = o.getValue(key).jsonPrimitive.content
    }

    fun write(
        results: ResultCollector,
        out: Path,
        maxAssets: Int = Int.MAX_VALUE,
        maxComponents: Int = Int.MAX_VALUE,
        allowPartial: Boolean = false,
        scanComplete: Boolean = true,
    ): Written {
        val s = TestOptions.defaults.settings()
        val input = TailInput(
            fileName = "app.apk", inputSha256 = "ab".repeat(32), inputKind = InputKind.APK, asOf = TestOptions.asOf, toolInfo = TestOptions.tool,
            results = results, scanComplete = scanComplete, deterministic = true,
            gates = ExitGates(failOnCoverage = FailOnCoverage.NONE, allowPartial = allowPartial), warnings = emptyList(),
            nonDefaultOptions = emptyList(), effectiveOptions = sortedMapOf(OptionKeys.REPRODUCIBLE to "true"),
            objectLimits = s.objectLimits.copy(assetsPerInventory = maxAssets, componentsPerInventory = maxComponents),thresholds = s.thresholds,
            coverage = ExitPolicy.coverage(results, s.thresholds.coverage, scanAborted = false, anomalousInput = false),
        )
        return Written(OutputPipelineTail().write(input, Files.createDirectories(out)), out)
    }
}
