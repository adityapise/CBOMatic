package dev.cbomatic.cli

import dev.cbomatic.api.CodeMeanings
import dev.cbomatic.api.CoverageNotes
import dev.cbomatic.api.Framework
import dev.cbomatic.api.RunExit
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.extension
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** The words that no public text may use (§7.5). */
internal val BANNED_WORDS = Regex("(?i)quantum[-\\s]+safe|compliant|certified|approved")

/** The public texts: README, policies and `docs/` (Appendix E launch kit #4). Wording rules of §7.5, and facts that must equal the code. */
class DocsWordingTest {
    private val root = CliFx.repoRoot

    /** Relative path (`/`-separated) to text, for every page a user reads. */
    private val pages: Map<String, String> = (
        listOf("README.md", "SECURITY.md", "CONTRIBUTING.md", "NOTICE", "release/README.txt", "release/rc1-checklist.md", "examples/supplement.example.yaml", "samples/README.md", "samples/index.html", "samples/demo-bank-filled/cover-letter.md").map { root.resolve(it) } +
            Files.walk(root.resolve("docs")).use { w -> w.filter { Files.isRegularFile(it) && it.extension in setOf("md", "txt", "html") }.toList() } +
            listOf("ISSUE_TEMPLATE", "DISCUSSION_TEMPLATE").flatMap { folder -> Files.list(root.resolve(".github").resolve(folder)).use { it.toList() } }
        ).associate { root.relativize(it).toString().replace('\\', '/') to Files.readString(it) }.toSortedMap()

    private fun hits(pattern: Regex): List<String> = pages.flatMap { (page, text) ->
        pattern.findAll(text).map { "$page:${text.take(it.range.first).count { c -> c == '\n' } + 1}: ${it.value}" }
    }

    private fun page(name: String): String = pages.getValue(name)

    private fun words(text: String): String = text.replace(Regex("\\s+(> )?"), " ")

    /** The cells of the Markdown table rows of [text]. */
    private fun rows(text: String): List<List<String>> = text.lines().filter { it.startsWith("| ") }
        .map { row -> row.removePrefix("|").removeSuffix("|").split(" | ").map { it.trim() } }

    @Test
    fun `no banned word in the README, the policies and docs`() {
        assertEquals(emptyList(), hits(BANNED_WORDS))
    }

    @Test
    fun `the banned-word pattern finds a word that is split over two lines`() {
        assertTrue(BANNED_WORDS.containsMatchIn("Quantum\nsafe"))
    }

    @Test
    fun `no logo or image, no e-mail address but the project's, and no link to the website that is not active`() {
        assertEquals(emptyList(), hits(Regex("!\\[|(?i)<img")))
        assertEquals(emptyList(), hits(Regex("[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\\.[A-Za-z.]+")).filterNot { it.endsWith(": cbomatic@gmail.com") || it.endsWith(": cbomatic@gmail.com.") })
        assertEquals(emptyList(), hits(Regex("(?i)cbomatic\\.in\\b")))
    }

    @Test
    fun `every page of the docs minimum set exists and the README links to it`() {
        val set = listOf(
            "start-here", "which-file", "sdk-in-host", "reading-results", "submitting-to-banks", "cover-letter-template", "field-mapping", "supplement",
            "exit-codes", "faq-bank-reviewers", "security-pack", "validation/v0.1",
        ).map { "docs/$it.md" }
        for (file in set) assertTrue(file in pages && "]($file)" in page("README.md"), file)
        for (file in listOf("SECURITY.md", "CONTRIBUTING.md", "LICENSE", "NOTICE")) assertTrue("]($file)" in page("README.md"), file)
    }

    @Test
    fun `the README and the beginner page name one version, and their download links fit it`() {
        val version = Regex("\\\$version = '([0-9.]+)'").find(page("README.md"))!!.groupValues[1]
        for (name in listOf("README.md", "docs/start-here.md")) {
            val text = page(name)
            val links = Regex("releases/download/v([0-9.]+)/(?:cbomatic-([0-9.]+)-(?:windows|linux)-x64\\.zip|SHA256SUMS\\.txt)\\)").findAll(text).toList()
            assertTrue(links.size >= 2, name)
            assertEquals(setOf(version), links.flatMap { it.groupValues.drop(1) }.filter { it.isNotEmpty() }.toSet(), name)
            assertEquals(setOf(version), Regex("cbomatic-([0-9]+\\.[0-9]+\\.[0-9]+)-").findAll(text).map { it.groupValues[1] }.toSet(), name)
        }
    }

    @Test
    fun `relative links lead to a file, or to a page of the GitHub repository`() {
        val bad = pages.filterKeys { it.endsWith(".md") }.flatMap { (page, text) ->
            Regex("]\\(([^)\\s]+)\\)").findAll(text).map { it.groupValues[1] }.filterNot { it.startsWith("https://") }.filterNot { link ->
                val folder = root.resolve(page).parent
                // GitHub shows a file below <repository>/blob/<branch>/, so two more steps up lead to the repository itself.
                val repository = "../".repeat(root.relativize(folder).toString().split('/', '\\').count { it.isNotEmpty() } + 2)
                if (link.startsWith(repository)) link.removePrefix(repository) in GITHUB_PAGES else Files.isRegularFile(folder.resolve(link.substringBefore('#')))
            }.map { "$page: $it" }
        }
        assertEquals(emptyList(), bad)
    }

    @Test
    fun `exit-codes_md has every code with the meaning that the tool prints`() {
        val table = rows(page("docs/exit-codes.md")).associateBy { it.first() }
        for ((code, meaning) in CodeMeanings.codes) {
            val texts = listOf(meaning.meaning, meaning.whatToDo ?: "-")
            assertEquals(if (code.startsWith("CBM-E")) listOf(code, ErrorCatalogue.exit(code).toString()) + texts else listOf(code) + texts, table[code])
        }
        assertEquals(CodeMeanings.codes.keys.toList(), table.keys.filter { it.startsWith("CBM-") })
        for (code in CodeMeanings.exitCodes) {
            // `exit <n> - <label>: <explanation>`, without the severity or level of a real scan.
            val meaning = RunExit(code, emptyList()).meaning
            val row = table.getValue(code.toString())
            assertEquals(meaning.meaning, "${row[1]}: ${row[2]}")
            assertEquals(meaning.whatToDo ?: "-", row[3])
        }
    }

    @Test
    fun `field-mapping_md has every Table 9 and Table 8 field once, in the order of the CSV files`() {
        val sections = page("docs/field-mapping.md").split("\n## ").associate { it.substringBefore('\n') to it.substringAfter('\n') }
        val submission = Golden.DEMO_BANK.dir.resolve("submission")
        fun header(file: String): List<String> = Files.readAllLines(submission.resolve(file))[2].split(',')
        for (group in listOf("Algorithms", "Keys", "Protocols", "Certificates")) {
            val fields = header("certin-${group.lowercase()}.csv").takeWhile { !it.startsWith("[CBOMatic]") }
            // The first table of the section: header, fields.
            assertEquals(listOf("Field") + fields, rows(sections.getValue("Table 9: $group").substringBefore("Key kind`")).map { it.first() }, group)
        }
        val product = Files.readAllLines(submission.resolve("certin-product.csv")).drop(3).map { it.substringBefore(',') }.takeWhile { it != "List" }
        assertEquals(listOf("Element") + product, rows(sections.getValue("Table 8: Product")).map { it.first() })
    }

    @Test
    fun `the README has the cross-platform text of the tool`() {
        assertTrue(words(CoverageNotes.crossPlatform(Framework.FLUTTER)) in words(page("README.md")))
    }

    private companion object {
        val GITHUB_PAGES = setOf("releases", "discussions", "issues", "security/advisories/new")
    }
}
