package dev.cbomatic.cli

import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.io.TempDir

/**
 * Board item H08b: one scan of `fixtures/demo-react-native`, our own test app with a real Metro bundle. The expected texts
 * and counts are written out here, from its `EXPECTED.md`, not taken from the writers.
 */
class ReactNativeScanTest {
    @TempDir
    lateinit var dir: Path

    private val out: Path get() = dir.resolve("out")
    private val folder = CliFx.repoRoot.resolve("fixtures").resolve("demo-react-native")

    private val sentence = "React Native app: of the JavaScript code, only calls into known builds of crypto-js, node-forge and jsencrypt " +
        "in Hermes bytecode are analysed. All other JavaScript is not analysed."
    private val notes = listOf("1 use of crypto-js", "3 uses of node-forge", "2 uses of jsencrypt")
        .map { "$it in the React Native code could not be followed. Algorithms used there can be missing from this list." }

    private fun scan(): String {
        Files.write(dir.resolve(APK), Files.readAllBytes(folder.resolve(APK)))
        val run = InstalledCli(dir).run("scan", APK, "-o", "out", "--format", "all,rbi,xlsx")
        assertEquals(5, run.code, run.stderr)
        return run.resultLine()
    }

    /** The text as a reader sees it: the HTML writers put `&#40;` for an opening bracket. */
    private fun text(file: String): String = Files.readString(out.resolve(file)).replace("&#40;", "(").replace("&#39;", "'")

    @Test
    fun `every output says what was read of the React Native code`() {
        val line = scan()
        assertTrue("React Native app: most JavaScript code not analysed; low coverage is expected, see READ-ME-FIRST.txt" in line, line)
        val summary = SummaryView.read(out.resolve("internal/summary.json"))
        assertEquals("MINIMAL", summary.level)
        assertTrue(summary.signals.containsAll(setOf("FRAMEWORK-RN", "CODE-SHARE", "HERMES-NOT-FOLLOWED")), "${summary.signals}")
        CoveragePlaces(out, "MINIMAL", summary.codeBytesShare).assertEverywhere(line)
        for (file in listOf("READ-ME-FIRST.txt", "submission/submission.html", "internal/report.md", "internal/report.html")) {
            val shown = text(file)
            val near = shown.lines().filter { "node-forge" in it || "HERMES" in it }.joinToString("\n")
            assertTrue(sentence in shown, "$file: no coverage sentence\n$near")
            for (note in notes) assertTrue(note in shown, "$file: no note '$note'\n$near")
        }
        // summary.json has the codes; the texts are in the files above.
        assertTrue("HERMES-NOT-FOLLOWED" in text("internal/summary.json"))
        val cbom = CbomView(out.resolve("submission/cbom.cdx.json"))
        // One property for each note; the CBOM holds them all.
        val written = text("submission/cbom.cdx.json")
        for (note in notes) assertTrue(note in written, "cbom: no note '$note'")
        assertTrue(cbom.property(cbom.subject, "coverageSignal:HERMES-NOT-FOLLOWED") != null)
    }

    @Test
    fun `the calls of the bundle are the findings of EXPECTED, with the function as their place`() {
        scan()
        val cbom = CbomView(out.resolve("submission/cbom.cdx.json"))
        val places = cbom.components.flatMap { c ->
            val occurrences = c["evidence"]?.jsonObject?.get("occurrences")?.jsonArray.orEmpty().map { it.jsonObject }
            occurrences.filter { it.getValue("location").jsonPrimitive.content == BUNDLE && it["symbol"]?.jsonPrimitive?.content?.let(FUNCTION::containsMatchIn) == true }
                .map { c.getValue("name").jsonPrimitive.content to "${it.getValue("symbol").jsonPrimitive.content} @${it.getValue("offset").jsonPrimitive.content}" }
        }
        println(places.sortedBy { it.toString() }.joinToString("\n") { "${it.first}: ${it.second}" })
        // T01-T08, T11-T14, T21, T22, T24, T31, T32, T43, T44, T52: 20 places.
        assertEquals(EXPECTED_PLACES, places.groupingBy { it.first }.eachCount().toSortedMap(), places.joinToString("\n"))
    }

    /** H08b: the old sentence named a version and would be false now. The records of v0.1 keep it. */
    @Test
    fun `no source, output or doc keeps the old sentences about frameworks and findings`() {
        val old = listOf("not analysed by CBOMatic " + "v0.1", "no findings " + "yet")
        val skip = setOf("build", "company")
        val hits = CliFx.repoRoot.toFile().walkTopDown().onEnter { it.name == ".github" || (it.name !in skip && !it.name.startsWith(".")) }
            .filter { it.isFile && it.extension in setOf("kt", "md", "html", "txt", "json", "yaml") }
            .filterNot { it.relativeTo(CliFx.repoRoot.toFile()).invariantSeparatorsPath.startsWith("docs/validation/") }
            .filter { file -> file.readText().let { text -> old.any { it in text } } }
            .map { it.relativeTo(CliFx.repoRoot.toFile()).invariantSeparatorsPath }.toList()
        assertEquals(emptyList(), hits)
    }

    @Test
    fun `no path of the build machine is in the bundle or the APK`() {
        for (name in listOf(APK, "index.android.bundle")) {
            val bytes = String(Files.readAllBytes(folder.resolve(name)), Charsets.ISO_8859_1)
            for (trace in listOf("AppData", ":\\Users", "/home/", "/Users/", "Aditya")) assertTrue(trace !in bytes, "$name: $trace")
        }
    }

    private companion object {
        const val APK = "demo-react-native.apk"
        const val BUNDLE = "assets/index.android.bundle"
        val FUNCTION = Regex("function \\d+")
        val EXPECTED_PLACES: Map<String, Int> = sortedMapOf(
            "AES" to 5, "AES-CBC" to 1, "AES-GCM" to 1, "DES" to 1, "3DES" to 1, "HMAC-SHA-256" to 1, "SHA-256" to 1, "PBKDF2" to 2,
            "RC4" to 1, "Rabbit" to 1, "RSA-PKCS1-1.5" to 3, "RSA-1024" to 1, "RSA-2048" to 1,
        )
    }
}
