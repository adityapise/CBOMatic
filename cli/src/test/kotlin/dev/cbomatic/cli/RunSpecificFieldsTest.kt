package dev.cbomatic.cli

import dev.cbomatic.engine.runner.RunClock
import java.nio.file.Files
import java.nio.file.Path
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.fail
import org.junit.jupiter.api.io.TempDir

/**
 * §8.10 default mode: two runs on different days with the same `--as-of` differ only in `metadata.timestamp`,
 * `serialNumber`, the run date of the disclaimer, and the timestamp and durations of `summary.json`.
 */
class RunSpecificFieldsTest {
    @TempDir
    lateinit var dir: Path

    private class Run(val tree: OutputTree, val now: Instant) {
        val date: LocalDate = LocalDate.ofInstant(now, ZoneOffset.UTC)

        fun text(file: String): String = tree.files.getValue(file).toString(Charsets.UTF_8)
    }

    /** A run-specific field: the files it may be in and its exact form in one run (group 1 stays, the rest is masked). */
    private class Field(val name: String, val inFile: (String) -> Boolean, val pattern: (Run) -> Regex)

    private val fields = listOf(
        Field("metadata.timestamp", { it == CBOM }) { Regex("(\"timestamp\": *)\"${Regex.escape(it.now.toString())}\"") },
        Field("serialNumber", { it == CBOM }) { Regex("(\"serialNumber\": *)\"urn:uuid:$UUID_V4\"") },
        Field("disclaimer date", { it != SUMMARY }) { Regex("( on )${it.date}(?=, evaluated as of 2027-04-16, )") },
        Field("generated-on date", { it.endsWith(".html") || it.endsWith(".md") }) { Regex("(Generated on[^0-9\n]*)${it.date}") },
        Field("summary timestamp", { it == SUMMARY }) { Regex("(\"timestamp\": *)\"${Regex.escape(it.now.toString())}\"") },
        Field("summary durations", { it == SUMMARY }) { Regex("(\"(?:total|ingest|analyzers|writers)\": *)[0-9]+(?=,?\n)") },
    )

    private fun scan(name: String, now: String): Run {
        val instant = Instant.parse(now)
        val cwd = Files.createDirectory(dir.resolve(name))
        val rec = CliFx.Recorded()
        val clock = RunClock(zone = { ZoneOffset.UTC }, now = { instant })
        val args = arrayOf("scan", CliFx.kotlinApk.toString(), "-o", "out", "--as-of", "2027-04-16", "--fail-on-coverage", "none")
        val code = Cli(rec.console, clock, cwd, { null }).run(args)
        assertEquals(0, code, rec.errText)
        return Run(OutputTree.read(cwd.resolve("out")), instant)
    }

    /** Masks every run-specific field and records in [seen] which ones were there. */
    private fun mask(run: Run, seen: MutableSet<String>): OutputTree = OutputTree.of(
        run.tree.files.keys.associateWith { file ->
            fields.filter { it.inFile(file) }.fold(run.text(file)) { text, field ->
                field.pattern(run).replace(text) {
                    seen += field.name
                    "${it.groupValues[1]}<${field.name}>"
                }
            }.toByteArray(Charsets.UTF_8)
        },
    )

    @Test
    fun `two default-mode runs differ only in the run-specific fields`() {
        val first = scan("first", "2027-05-03T04:05:06Z")
        val second = scan("second", "2027-06-21T17:18:19Z")
        for (run in listOf(first, second)) {
            val seen = mutableSetOf<String>()
            mask(run, seen)
            assertEquals(fields.map { it.name }.toSet(), seen, "every run-specific field must be present")
        }
        mask(first, mutableSetOf()).difference(mask(second, mutableSetOf()))
            ?.let { fail("something outside the §8.10 list differs between two default-mode runs\n$it") }
        val serial = Regex("\"serialNumber\": *\"urn:uuid:($UUID_V4)\"")
        assertNotEquals(serial.find(first.text(CBOM))?.value, serial.find(second.text(CBOM))?.value, "serialNumber is random in default mode")
    }

    private companion object {
        const val CBOM = "submission/cbom.cdx.json"
        const val SUMMARY = "internal/summary.json"
        const val UUID_V4 = "[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
    }
}
