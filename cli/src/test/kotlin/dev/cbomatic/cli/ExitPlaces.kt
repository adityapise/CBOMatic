package dev.cbomatic.cli

import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipFile
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * §4.5: every output of one scan states the final exit [code], none states another, and no output shows an exit code or
 * a `CBM-` code without its meaning. The expected forms are written out here, not taken from the writers.
 */
class ExitPlaces(private val out: Path, private val code: Int) {
    fun assertEverywhere(stdout: String, stderr: String) {
        assertTrue("; exit $code - " in stdout, "stdout: $stdout")
        mapOf(
            "READ-ME-FIRST.txt" to "RESULT: exit $code - ",
            "internal/report.md" to "| Exit | $code - ",
            "internal/report.html" to "<tr><td>Exit</td><td>$code - ",
            SUBMISSION to "<p class=\"result\">Scan result: exit $code - ",
        ).forEach { (file, start) -> assertEquals(1, text(file).lines().count { it.startsWith(start) }, "$file: lines that start with $start") }
        assertEquals(code, SummaryView.read(out.resolve("internal/summary.json")).exitCode, "summary.json")
        val files = HostileScan.files(out)
        if (OutputFolder.SCAN_LOG in files) assertEquals(1, text(OutputFolder.SCAN_LOG).lines().count { it.startsWith("exit $code - ") }, "scan.log")
        for (name in files.filter { it.endsWith(OutputFolder.BUNDLE_SUFFIX) }) {
            val zipped = ZipFile(out.resolve(name).toFile()).use { zip -> zip.getInputStream(zip.getEntry("submission.html")).readBytes().toString(Charsets.UTF_8) }
            assertEquals(text(SUBMISSION), zipped, "submission.html in the bundle")
        }
        val texts = files.filterNot { it.endsWith(OutputFolder.BUNDLE_SUFFIX) }.associateWith(::text) + mapOf("stdout" to stdout, "stderr" to stderr)
        for ((name, text) in texts) {
            assertEquals(emptySet(), CLAIM.findAll(text).map { it.groupValues[1].toInt() }.toSet() - code, "$name states another exit code")
            assertNoBareCode(name, text)
        }
    }

    // Lenient decoding: the workbook is a ZIP, and its stored XML holds the texts as they are.
    private fun text(file: String): String = String(Files.readAllBytes(out.resolve(file)), Charsets.UTF_8)

    companion object {
        private const val SUBMISSION = "submission/submission.html"
        private val CLAIM = Regex("(?i)\\bexit ([0-5]) - ")
        private val BARE = Regex("CBM-[EW][0-9]{3}(?! - \\S)|(?i:\\bexit [0-5]\\b)(?! - \\S| \\()")

        /** Fails when [text], the output called [name], holds a code without its meaning. */
        fun assertNoBareCode(name: String, text: String) {
            val bare = if (name.endsWith(".json")) bareIn(Json.parseToJsonElement(text)) else BARE.findAll(text.replace("&#40;", "(")).map { it.value }.toList()
            assertEquals(emptyList(), bare, "$name: codes without a meaning")
        }

        /** In JSON a `code` may stand alone when a `meaning` is next to it. */
        private fun bareIn(e: JsonElement): List<String> = when (e) {
            is JsonObject -> e.entries.filterNot { (k, _) -> k == "code" && (e["meaning"] as? JsonPrimitive)?.content.orEmpty().isNotBlank() }.flatMap { bareIn(it.value) }
            is JsonArray -> e.flatMap(::bareIn)
            is JsonPrimitive -> BARE.findAll(e.content).map { it.value }.toList()
        }
    }
}
