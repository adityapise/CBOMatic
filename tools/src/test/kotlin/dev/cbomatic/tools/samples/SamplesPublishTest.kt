package dev.cbomatic.tools.samples

import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.createDirectories
import kotlin.io.path.readText
import kotlin.io.path.writeText
import kotlin.test.Test
import kotlin.test.assertEquals
import org.junit.jupiter.api.io.TempDir

class SamplesPublishTest {
    @Test
    fun `new scan files replace the old ones, hand-written files stay, the scan log is left out`(@TempDir dir: Path) {
        val scan = dir.resolve("scan")
        write(scan, "READ-ME-FIRST.txt" to "new", "internal/scan.log" to "log", "internal/report.md" to "new", "submission/a.csv" to "new")
        val sample = dir.resolve("sample")
        write(sample, "READ-ME-FIRST.txt" to "old", "submission/gone.csv" to "old", "supplement.yaml" to "by hand")

        Samples.publish(scan, sample)

        val expected = mapOf(
            "READ-ME-FIRST.txt" to "new", "internal/report.md" to "new", "submission/a.csv" to "new", "supplement.yaml" to "by hand",
        )
        val actual = Files.walk(sample).use { s -> s.filter { Files.isRegularFile(it) }.toList() }
            .associate { sample.relativize(it).joinToString("/") to it.readText() }
        assertEquals(expected, actual)
    }

    private fun write(root: Path, vararg files: Pair<String, String>) = files.forEach { (name, text) ->
        val file = root.resolve(name)
        file.parent.createDirectories()
        file.writeText(text)
    }
}
