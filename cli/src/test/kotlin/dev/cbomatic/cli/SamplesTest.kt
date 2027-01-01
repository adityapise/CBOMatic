package dev.cbomatic.cli

import dev.cbomatic.api.CoverageNotes
import dev.cbomatic.api.Framework
import dev.cbomatic.outputs.html.StrictHtml
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyStore
import java.security.interfaces.RSAPrivateCrtKey
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.io.TempDir

/** The checked-in sample outputs (`samples/`, §3.10, Appendix E launch kit #5), which are meant to be published. */
class SamplesTest {
    private val samples: Path = CliFx.repoRoot.resolve("samples")
    private val filled: Path = samples.resolve(FILLED)

    /** Every file below `samples/`, the hand-written ones too. */
    private val tree: OutputTree = OutputTree.read(samples)
    private val texts: Map<String, String> = tree.files.mapValues { it.value.toString(Charsets.UTF_8) }

    private fun summary(sample: String): JsonElement = Json.parseToJsonElement(texts.getValue("$sample/internal/summary.json"))

    private fun JsonElement.text(vararg path: String): String =
        path.fold(this) { e, key -> e.jsonObject.getValue(key) }.jsonPrimitive.content

    @Test
    fun `samples has the output folders and the hand-written files, nothing else`() {
        val byHand = listOf(".nojekyll", "README.md", "index.html", "regenerate.ps1", "regenerate.sh", "$FILLED/cover-letter.md", "$FILLED/supplement.yaml")
        val generated = listOf("demo-bank", FILLED, HONEST, REACT).flatMap { s -> OutputTree.FILES.map { "$s/$it" } }
        // The files as they are on disk: OutputTree would leave a scan.log out.
        assertEquals((byHand + generated).sorted(), HostileScan.files(samples))
    }

    @Test
    fun `no private key, no local path, no user name and no e-mail address`() {
        val keys = listOf("zoo-debug", "zoo-release").map { alias ->
            val store = KeyStore.getInstance("PKCS12")
            Files.newInputStream(CliFx.repoRoot.resolve("fixtures").resolve("keys").resolve("$alias.p12")).use { store.load(it, KEY_PASSWORD) }
            LeakNeedles.privateKey(alias, store.getKey(alias, KEY_PASSWORD) as RSAPrivateCrtKey)
        }
        val needles = keys.reduce { a, b -> a + b } + LeakNeedles.weakKey("demo bank key", DEMO_BANK_KEY.toByteArray()) + ("private key" to "PRIVATE KEY")
        assertEquals(emptyList(), LeakNeedles.find(needles, tree.files.mapValues { it.value.toString(Charsets.ISO_8859_1) }))
        assertEquals(emptyList(), LocalTraces.find(tree))
        val address = Regex("[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\\.[A-Za-z.]+")
        assertEquals(emptyList(), texts.flatMap { (file, text) -> address.findAll(text).map { "$file: ${it.value}" } })
    }

    @Test
    fun `every output has its coverage level, and the box in submission_html is red`() {
        for ((sample, level) in mapOf("demo-bank" to "REDUCED", FILLED to "REDUCED", HONEST to "MINIMAL", REACT to "MINIMAL")) {
            val share = summary(sample).text("coverage", "codeBytesShare")
            // For submission.html: class `coverage not-full` and its red border (CoveragePlaces).
            CoveragePlaces(samples.resolve(sample), level, share).written.forEach { (file, check) -> check(file) }
            CbomCheck.assertAllValid(samples.resolve(sample))
        }
    }

    @Test
    fun `honest-coverage is the Flutter app of the corpus, with exit 5 and the cross-platform message`() {
        val s = summary(HONEST)
        val row = Files.readAllLines(CliFx.repoRoot.resolve("corpus").resolve("fdroid.csv")).single { it.startsWith("fluffychat,") }
        assertTrue(s.text("input", "sha256") in row, "another APK than in corpus/fdroid.csv")
        assertEquals("5", s.text("exit", "code"))
        val message = CoverageNotes.crossPlatform(Framework.FLUTTER)
        for (file in listOf("READ-ME-FIRST.txt", "internal/report.md")) assertTrue(message in texts.getValue("$HONEST/$file"), file)
        val page = StrictHtml.parse(texts.getValue("$HONEST/submission/submission.html"))
        assertTrue(message.replace("`", "") in page.documentElement.textContent)
    }

    @Test
    fun `react-native is our own test app, with exit 5 and the cross-platform message`() {
        assertEquals("5", summary(REACT).text("exit", "code"))
        assertEquals("demo-react-native.apk", summary(REACT).text("input", "fileName"))
        val message = CoverageNotes.crossPlatform(Framework.RN)
        for (file in listOf("READ-ME-FIRST.txt", "internal/report.md")) assertTrue(message in texts.getValue("$REACT/$file"), file)
    }

    @Test
    fun `the samples of our own apps are what the tool writes today`(@TempDir dir: Path) {
        val supplement = filled.resolve("supplement.yaml").toString()
        val options = mapOf("demo-bank" to emptyArray(), FILLED to arrayOf("--supplement", supplement, "--artefact-role", "shipped"))
        val all = options.map { (sample, extra) -> Triple(sample, Golden.DEMO_BANK, extra) } +
            Triple(REACT, Golden.DEMO_REACT_NATIVE, emptyArray())
        for ((sample, app, extra) in all) {
            val cwd = Files.createDirectory(dir.resolve(sample))
            // The samples of a release have its version, a local build has another one (§8.10 rule 6).
            val s = summary(sample)
            val out = Goldens.scan(app.artefact, cwd, *extra, version = s.text("tool", "version"), asOf = s.text("run", "asOf"))
            val committed = OutputTree.of(OutputTree.FILES.associateWith { tree.files.getValue("$sample/$it") })
            committed.difference(OutputTree.read(out))?.let { fail("samples/$sample is out of date; run samples/regenerate.ps1 or .sh\n$it") }
        }
        assertEquals(1, listOf("demo-bank", FILLED, HONEST, REACT).map { summary(it).text("tool", "version") }.distinct().size, "samples of different tool versions")
    }

    @Test
    fun `the cover letter has the facts of the scan next to it, and every serious finding`() {
        val letter = texts.getValue("$FILLED/cover-letter.md")
        val s = summary(FILLED)
        fun row(name: String, value: String) = assertTrue("| $name | $value |" in letter, "cover-letter.md: '$name' is not '$value'")
        row("Scanned file", s.text("input", "fileName"))
        row("SHA-256 of the scanned file", s.text("input", "sha256"))
        row("Version", "${s.text("input", "versionName")} (${s.text("input", "versionCode")})")
        row("Artefact role", s.text("input", "artefactRole"))
        row("Tool and rule pack", "CBOMatic ${s.text("tool", "version")}, rule pack ${s.text("tool", "rulePack")}")
        row("Evaluation date", s.text("run", "asOf"))
        row("Coverage level", "${s.text("coverage", "level")}, ${s.text("coverage", "codeBytesShare")}% of code bytes analysed")
        val signer = Regex("Scanned signer certificate SHA-256,([0-9a-f]{64}),").find(texts.getValue("$FILLED/submission/certin-product.csv"))
        row("SHA-256 of the app-signing certificate", requireNotNull(signer).groupValues[1])

        // The report has "- <severity> `<rule>` ..." for every hit. QV- rules share the letter's row on quantum-vulnerable items.
        val serious = Regex("(?m)^- (CRITICAL|HIGH|MEDIUM) `([A-Z0-9-]+)`").findAll(texts.getValue("$FILLED/internal/report.md"))
            .map { it.groupValues[1] to it.groupValues[2] }.toSet()
        assertTrue(serious.size >= 5, serious.toString())
        for ((severity, rule) in serious.filterNot { it.second.startsWith("QV-") }) assertTrue("$rule ($severity)" in letter, "$rule ($severity)")
        // README.md and index.html say that eight fields stay open.
        assertTrue("OPEN ITEMS TO FILL BEFORE SUBMITTING (8)\n" in texts.getValue("$FILLED/READ-ME-FIRST.txt"))
    }

    @Test
    fun `the index page has no script and no external asset, and its links lead to files of the samples`() {
        val page = StrictHtml.parse(texts.getValue("index.html"))
        val elements = StrictHtml.all(page, "*")
        val allowed = setOf("html", "head", "meta", "title", "style", "body", "h1", "h2", "p", "ul", "li", "a", "code")
        assertEquals(emptySet(), elements.map { it.tagName }.toSet() - allowed)
        val attributes = elements.flatMap { e -> (0 until e.attributes.length).map { "${e.tagName} ${e.attributes.item(it).nodeName}" } }.toSet()
        assertEquals(setOf("html lang", "meta charset", "meta http-equiv", "meta name", "meta content", "p class", "a href"), attributes)
        val css = StrictHtml.all(page, "style").single().textContent
        assertTrue("url(" !in css && "@import" !in css, "external asset in the style sheet")

        val links = StrictHtml.all(page, "a").map { it.getAttribute("href") }
        assertEquals(emptyList(), links.filterNot { it in tree.files }, "links that lead to no file below samples/")
        assertEquals(setOf("demo-bank", FILLED, HONEST, REACT), links.map { it.substringBefore('/') }.toSet())
    }

    private companion object {
        const val FILLED = "demo-bank-filled"
        const val HONEST = "honest-coverage"
        const val REACT = "react-native"

        /** Public on purpose (`fixtures/keys/README.md`). */
        val KEY_PASSWORD = "zoo-test-only".toCharArray()

        /** The hard-coded key of the demo bank app (its `CryptoBox.kt`), a guessable text: neither it nor a hash of it may be printed. */
        const val DEMO_BANK_KEY = "DemoBank2027Key!"
    }
}
