package dev.cbomatic.cli

import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.exists
import kotlin.io.path.readText
import kotlin.test.Test
import kotlin.test.assertEquals

/** `docs/architecture.md` says what the code does: modules and their arrows, analyzers, named tests, fuzz targets. */
class ArchitectureDocTest {
    private val root: Path = Path.of("").toAbsolutePath().let { if (it.resolve("settings.gradle.kts").exists()) it else it.parent }
    private val doc = root.resolve("docs/architecture.md").readText().replace("\r\n", "\n")
    private val shipped = listOf("api", "proto", "engine", "analyzers", "outputs", "cli")

    private fun section(number: Int): String = doc.substringAfter("\n## $number. ").substringBefore("\n## ")

    /** The names in backticks in the first column of the tables of [text]. */
    private fun firstColumn(text: String): Set<String> = Regex("(?m)^\\| `(\\w+)` \\|").findAll(text).map { it.groupValues[1] }.toSet()

    private val testFiles: List<String> = shipped.map { root.resolve(it).resolve("src/test/kotlin") }.filter { it.exists() }
        .flatMap { dir -> Files.walk(dir).use { files -> files.map { it.fileName.toString() }.filter { it.endsWith(".kt") }.toList() } }
        .map { it.removeSuffix(".kt") }

    @Test
    fun `the module arrows are the dependencies of the build files`() {
        val dependency = Regex("(?m)^\\s*(?:implementation|api|runtimeOnly)\\(project\\(\":(\\w+)\"\\)\\)")
        val built = shipped.flatMap { from -> dependency.findAll(root.resolve("$from/build.gradle.kts").readText()).map { "$from --> ${it.groupValues[1]}" } }
        val drawn = Regex("(?m)^ +(\\w+ --> \\w+)$").findAll(section(3)).map { it.groupValues[1] }.toList()
        assertEquals(built.sorted(), drawn.sorted())
        assertEquals(shipped.toSet(), firstColumn(section(3)))
    }

    @Test
    fun `the table has every analyzer of the tool and no other`() {
        val services = root.resolve("analyzers/src/main/resources/META-INF/services")
        val lines = Files.list(services).use { files -> files.toList() }.flatMap { it.readText().lines() }
        val analyzers = lines.map { it.trim().substringAfterLast('.') }.filter { it.endsWith("Analyzer") }.toSet()
        assertEquals(analyzers, firstColumn(section(1)))
    }

    @Test
    fun `every named test exists, and the number of fuzz targets is right`() {
        val named = Regex("`(\\w+Test)`").findAll(doc).map { it.groupValues[1] }.toSet()
        assertEquals(emptySet(), named - testFiles.toSet())
        assertEquals("${testFiles.count { it.endsWith("FuzzTest") }}", Regex("also (\\d+) \\[fuzz targets]").find(doc)?.groupValues?.get(1))
    }
}
