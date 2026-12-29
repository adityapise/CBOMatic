package dev.cbomatic.cli

import dev.cbomatic.engine.runner.ChildLauncher
import dev.cbomatic.engine.runner.DefaultChildLauncher
import dev.cbomatic.api.BudgetKind
import dev.cbomatic.api.CodeMeanings
import dev.cbomatic.fixtures.ZipBuilder
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir

/** §9.2 catalogue: every code has its exit and text; one test per code the CLI raises (exit 2/3, nothing on stdout). */
class ErrorCatalogueTest {
    @TempDir
    lateinit var dir: Path

    private fun scan(file: String, bytes: ByteArray?, launcher: ChildLauncher = DefaultChildLauncher): Pair<Int, CliFx.Recorded> {
        bytes?.let { Files.write(dir.resolve(file), it) }
        val (code, rec) = CliFx.real(dir, "scan", file, "--temp-dir", "tmp", launcher = launcher)
        assertTrue(rec.out.isEmpty(), "stdout must stay empty on an error: ${rec.out}")
        assertFalse(Files.exists(dir.resolve("cbomatic-out")), "exit 2 writes no outputs")
        return code to rec
    }

    private fun assertLine(rec: CliFx.Recorded, expected: String) {
        val first = rec.errText.lines().first { it.startsWith("CBM-E") }
        assertTrue(first.startsWith(expected), "got: $first")
    }

    @Test
    fun `catalogue - every E code of 9_2 with its exit code`() {
        assertEquals((0..16).map { "CBM-E%03d".format(it) }, ErrorCatalogue.CODES)
        assertEquals(setOf("CBM-E000", "CBM-E010"), ErrorCatalogue.CODES.filter { ErrorCatalogue.exit(it) == 3 }.toSet())
        assertTrue(ErrorCatalogue.CODES.filter { it !in setOf("CBM-E000", "CBM-E010") }.all { ErrorCatalogue.exit(it) == 2 })
        assertEquals(3, ErrorCatalogue.exit("CBM-E999"))
        assertTrue(ErrorCatalogue.message("CBM-E999", null).startsWith("CBM-E000 - "))
    }

    /** §4.5: a code used anywhere in the shipped sources without a line in the table of meanings fails here. */
    @Test
    fun `every code in the shipped sources has a meaning`() {
        val root = generateSequence(Path.of("").toAbsolutePath()) { it.parent }.first { Files.exists(it.resolve("settings.gradle.kts")) }
        val used = sortedSetOf<String>()
        for (module in listOf("api", "proto", "engine", "analyzers", "outputs", "cli")) {
            val main = root.resolve(module).resolve("src").resolve("main")
            if (!Files.isDirectory(main)) continue
            val sources = Files.walk(main).use { w -> w.filter { Files.isRegularFile(it) && it.fileName.toString().substringAfterLast('.') in setOf("kt", "yaml", "json") }.toList() }
            sources.filterNot { it.fileName.toString() == "CodeMeanings.kt" }.forEach { f -> CODE.findAll(Files.readString(f)).forEach { used += it.value } }
        }
        assertTrue(used.size > 15, "the search finds the codes: $used")
        assertEquals(emptySet(), used - CodeMeanings.codes.keys)
    }

    /**
     * C14: a diagnostic code without the `CBM-` prefix needs a line in [CodeMeanings.other]. A new literal of these
     * families fails here; one that never reaches a diagnostic goes into the list below.
     */
    @Test
    fun `every diagnostic code in the shipped sources has a meaning`() {
        val literal = Regex("\"((?:MATERIAL|ASN1|PEM|KEY|CERT|SIGNING|V1|DEX|ELF|MANIFEST|LIMIT|BUDGET|SPOOL|ASSET|COMPONENT|COVERAGE|UNIT|CHILD|ZIP)-[A-Z0-9-]*[A-Z0-9])\"")
        val used = sortedSetOf<String>()
        for (module in listOf("api", "engine", "analyzers", "outputs", "cli")) {
            val main = CliFx.repoRoot.resolve(module).resolve("src").resolve("main")
            val sources = Files.walk(main).use { w -> w.filter { it.fileName.toString().endsWith(".kt") }.toList() }
            sources.filterNot { it.fileName.toString() == "CodeMeanings.kt" }.forEach { f -> literal.findAll(Files.readString(f)).forEach { used += it.groupValues[1] } }
        }
        // `BUDGET-` codes are built from the budget's name.
        used += BudgetKind.entries.map { "BUDGET-" + it.name.replace('_', '-') }
        assertTrue("MATERIAL-TOO-MANY" in used && "ZIP-DD-MISMATCH" in used, "the search finds the codes: $used")
        // Coverage signals, log lines, and zip checks that end in a refusal or an ANOMALOUS-INPUT signal.
        val noDiagnostic = setOf(
            "ASN1-OK", "DEX-VERSION-UNKNOWN", "ELF-SEGMENT-TRUNCATED", "LIMIT-HIT", "MANIFEST-CLASSES-MISSING", "MATERIAL-TRUNCATED",
            "SIGNING-NOT-VERIFIED", "V1-SIGNATURE-MALFORMED",
        ) + listOf(
            "CD-BOUNDS", "CD-COUNT", "CD-GAP", "CD-RECORD", "DATA-BOUNDS", "DD-FLAG-MISMATCH", "DUPLICATE", "EMPTY", "LOCAL-HEADER",
            "LOCAL-MISMATCH", "LOCAL-OFFSET", "NAME-ABSOLUTE", "NAME-BACKSLASH", "NAME-DOTDOT", "NAME-ENCODING", "NAME-MISMATCH",
            "NO-EOCD", "OVERLAP", "PREAMBLE", "TRAILING-BYTES", "TRUNCATED", "ZIP64-CONFLICT", "ZIP64-EXTRA", "ZIP64-MISSING", "ZIP64-OFFSET",
        ).map { "ZIP-$it" }
        assertEquals(emptySet(), used - CodeMeanings.other.keys - noDiagnostic)
    }

    @Test
    fun `the scan help lists every exit code with its meaning`() {
        val (code, rec, _) = CliFx.plan(dir, "scan", "--help")
        assertEquals(0, code)
        val help = rec.out.toString().replace(Regex("\\s+"), " ")
        for (c in CodeMeanings.exitCodes) assertTrue("$c - ${CodeMeanings.exitLabel(c)}" in help, help)
    }

    @Test
    fun `CBM-E001 - IPA`() {
        val (code, rec) = scan("app.ipa", ZipBuilder().add("Payload/App.app/Info.plist", byteArrayOf(1)).build())
        assertEquals(2, code)
        assertLine(rec, "CBM-E001 - iOS apps are not supported")
    }

    @Test
    fun `CBM-E002 - a damaged AAR`() {
        val (code, rec) = scan("sdk.aar", ZipBuilder().add("AndroidManifest.xml", byteArrayOf(1)).add("classes.jar", byteArrayOf(2)).build(), OpenLibraryScan)
        assertEquals(2, code)
        assertLine(rec, "CBM-E002 - AAR/JAR files cannot be scanned yet; this arrives in v0.2: it cannot be read safely (ZIP-NO-EOCD).")
    }

    @Test
    fun `CBM-E002 - a JAR without classes gets the plain reason`() {
        val (code, rec) = scan("lib.jar", ZipBuilder().add("com/bank/A.class", ByteArray(10)).build(), OpenLibraryScan)
        assertEquals(2, code)
        assertLine(rec, "CBM-E002 - AAR/JAR files cannot be scanned yet; this arrives in v0.2: it has no class files that can be scanned.")
        assertFalse("LIB-NO-CLASSES" in rec.errText, rec.errText)
    }

    @Test
    fun `CBM-E003 - XAPK`() {
        val (code, rec) = scan("app.xapk", ZipBuilder().add("manifest.json", "{}".toByteArray()).add("base.apk", byteArrayOf(1)).build())
        assertEquals(2, code)
        assertLine(rec, "CBM-E003 - XAPK files cannot be scanned directly. Unzip and pass the APKs or the .apks set")
    }

    @Test
    fun `CBM-E007 - missing input`() {
        val (code, rec) = scan("missing.apk", null)
        assertEquals(2, code)
        assertLine(rec, "CBM-E007 - the input file is missing or cannot be read: missing.apk. ")
    }

    @Test
    fun `CBM-E008 - not a zip`() {
        val (code, rec) = scan("notes.apk", "hello".toByteArray())
        assertEquals(2, code)
        assertLine(rec, "CBM-E008 - the file is not an Android app")
    }

    @Test
    fun `CBM-E011 - invalid policy pack`() {
        Files.writeString(dir.resolve("pack.yaml"), "schemaVersion: 1\nrules: 7\n")
        val (code, rec, _) = CliFx.plan(dir, "scan", "app.apk", "--policy", "pack.yaml")
        assertEquals(2, code)
        assertLine(rec, "CBM-E011 - the rule pack has a mistake: ")
    }

    @Test
    fun `CBM-E000 - an unexpected exception is an internal error, exit 3`() {
        val rec = CliFx.Recorded()
        val code = Cli(rec.console, CliFx.clock, dir, { null }, ScanExecutor { error("boom with secret detail") }).run(arrayOf("scan", "a.apk"))
        assertEquals(3, code)
        assertEquals("CBM-E000 - something went wrong inside the tool. Please report it with internal/scan.log (it contains no app content).", rec.errText.trim())
        assertFalse(rec.errText.contains("boom"), "exception text is never copied (§11.4)")
    }

    @Test
    fun `CBM-E014 - validate on a file that is not JSON or missing`() {
        Files.writeString(dir.resolve("bad.json"), "not json")
        for (file in listOf("bad.json", "missing.json")) {
            val (code, rec, _) = CliFx.plan(dir, "validate", file)
            assertEquals(2, code)
            assertLine(rec, "CBM-E014 - this is not a JSON file, or it cannot be read")
        }
    }

    @Test
    fun `CBM-E015 - policy show with an unknown rule`() {
        val (code, rec, _) = CliFx.plan(dir, "policy", "show", "NO-SUCH-RULE")
        assertEquals(2, code)
        assertLine(rec, "CBM-E015 - the rule pack has no rule with this ID: NO-SUCH-RULE. Run cbomatic policy list")
    }

    @Test
    fun `messages are sanitised for the terminal`() {
        val msg = ErrorCatalogue.message("CBM-E007", "Cannot read a\u001b[31mb\u202Ec.apk.")
        assertFalse(msg.contains('\u001b'))
        assertFalse(msg.contains('\u202E'))
    }

    private companion object {
        val CODE = Regex("CBM-[EW][0-9]{3}")
    }
}
