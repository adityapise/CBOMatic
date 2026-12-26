package dev.cbomatic.cli

import java.nio.file.Files
import java.util.zip.ZipFile
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** The vendor guide in `docs/guide/` (DESIGN §3.9, JAN01). [DocsWordingTest] checks the banned words and links of the same files. */
class DocsWordingGuideTest {
    private val folder = CliFx.repoRoot.resolve("docs").resolve("guide")
    private val guide: String = Files.readString(folder.resolve("cert-in-cbom-android-vendors.md"))
    private val lines: List<String> = guide.lines()

    private val sources: List<String> = guide.substringAfter("\n## Sources\n").substringBefore("\n## ").lines().filter { it.isNotBlank() }

    /** The line numbers (from 0) of the opening fences. */
    private val blocks: List<Int> = lines.indices.filter { lines[it].startsWith("```") }.chunked(2).map { it.first() }

    @Test
    fun `the sources are numbered, have a URL, and each one is used`() {
        assertTrue(sources.isNotEmpty())
        assertEquals(emptyList(), sources.filterIndexed { i, line -> !line.matches(Regex("${i + 1}\\. .+ https://\\S+")) })
        val used = Regex("\\[(\\d+)]").findAll(guide.substringBefore("\n## Sources\n")).map { it.groupValues[1].toInt() }.toSortedSet()
        assertEquals((1..sources.size).toList(), used.toList())
    }

    @Test
    fun `every command block says whether it was tested`() {
        assertTrue(blocks.isNotEmpty())
        val mark = Regex("\\*\\*\\[(un)?tested]\\*\\* .+:")
        val unmarked = blocks.filterNot { block -> mark.matches(lines.take(block).last { it.isNotBlank() }) }
        assertEquals(emptyList(), unmarked.map { "line ${it + 1}" })
    }

    @Test
    fun `the guide ends with the licence line, and the licence text is beside it`() {
        val licence = "This guide is licensed under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/). " +
            "You may share and adapt it if you credit the author, Aditya Pise."
        assertTrue(guide.trim().replace(Regex("\\s+"), " ").endsWith(licence))
        assertTrue(Files.readString(folder.resolve("LICENSE.txt")).startsWith("Attribution 4.0 International"))
    }

    @Test
    fun `the product name is only in the one optional paragraph`() {
        val optional = Regex("(?s)<!-- optional paragraph: start.*?<!-- optional paragraph: end -->")
        // None is right too: the owner may delete it (L2).
        assertTrue(optional.findAll(guide).count() <= 1)
        assertEquals(emptyList(), Regex("(?i).*(cbomatic|droidcbom).*").findAll(guide.replace(optional, "")).map { it.value }.toList())
    }

    @Test
    fun `the tables have every Table 9 and Table 8 field with the spelling and order of the CSV files`() {
        val submission = Golden.DEMO_BANK.dir.resolve("submission")
        fun fields(heading: String): List<String> = guide.substringAfter("\n### $heading\n").substringBefore("\n### ").substringBefore("\n## ")
            .lines().filter { it.startsWith("| ") }.drop(1).map { it.removePrefix("| ").substringBefore(" |") }
        for (group in listOf("Algorithms", "Keys", "Protocols", "Certificates")) {
            val header = Files.readAllLines(submission.resolve("certin-${group.lowercase()}.csv"))[2].split(',')
            assertEquals(header.takeWhile { !it.startsWith("[CBOMatic]") }, fields("Table 9: $group"), group)
        }
        val product = Files.readAllLines(submission.resolve("certin-product.csv")).drop(3).map { it.substringBefore(',') }.takeWhile { it != "List" }
        assertEquals(product, fields("Table 8: Product"))
    }

    /** Checks the search pattern only. The commands around it are run by hand. */
    @Test
    fun `the pin pattern of step 2 finds the pins of the zoo app`() {
        val patterns = Regex("'(sha\\(256/.+?)'").findAll(guide).map { it.groupValues[1] }.toList()
        assertEquals(2, patterns.size, "Bash and PowerShell")
        val dex = ZipFile(CliFx.repoRoot.resolve("fixtures").resolve("bin").resolve("zoo-kotlin-r8.apk").toFile()).use { zip ->
            zip.getInputStream(zip.getEntry("classes.dex")).use { it.readBytes() }.toString(Charsets.ISO_8859_1)
        }
        val pins = listOf("sha1/Kw7VzxkKgbhCVUza0jnBnGCIY3U=", "sha256/j3d0mD7YECyg9RAVAt4lDbc48kkIQBTf0TVgyCH1FIk=")
        for (pattern in patterns) assertEquals(pins, Regex(pattern).findAll(dex).map { it.value }.distinct().sorted().toList())
    }
}
