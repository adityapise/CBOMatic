package dev.cbomatic.cli

import dev.cbomatic.fixtures.ElfBuilder
import dev.cbomatic.fixtures.ZipBuilder
import dev.cbomatic.outputs.csv.StrictCsv
import dev.cbomatic.outputs.html.StrictHtml
import dev.cbomatic.outputs.xlsx.StrictXlsx
import java.nio.file.Files
import java.nio.file.Path
import javax.tools.ToolProvider
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir

/** React Native inputs from a hostile or an unusual source, scanned from start to end (H08b). */
class ReactNativeHostileTest {
    @TempDir
    lateinit var dir: Path

    private class Scan(val out: Path, val files: Map<String, ByteArray>, val console: String)

    private fun scan(name: String, bytes: ByteArray): Scan {
        val input = Files.write(dir.resolve(name), bytes)
        val out = dir.resolve("out-$name")
        val (code, rec) = CliFx.real(dir, "scan", input.toString(), "-o", out.toString())
        assertTrue(code == 0 || code == 5, "exit $code\n${rec.errText}")
        CbomCheck.assertAllValid(out)
        return Scan(out, OutputTree.read(out).files, rec.out.toString() + rec.errText)
    }

    /** An AAR with one class of its own, compiled with the JDK's compiler. */
    private fun aar(): ZipBuilder {
        val source = Files.writeString(Files.createDirectories(dir.resolve("src")).resolve("Other.java"), "public class Other { public int one() { return 1; } }")
        val out = dir.resolve("classes")
        check(ToolProvider.getSystemJavaCompiler().run(null, null, null, "--release", "17", "-d", out.toString(), source.toString()) == 0) { "javac failed" }
        val classes = ZipBuilder().add("Other.class", Files.readAllBytes(out.resolve("Other.class")))
        return ZipBuilder()
            .add("AndroidManifest.xml", "<manifest package=\"com.example.sdk\"/>".toByteArray())
            .add("classes.jar", classes.build())
    }

    /** Control characters and direction overrides; tab and line breaks belong to the file formats. */
    private fun unsafe(c: Char) = (c.code < 32 && c !in "\t\r\n") || c.code in 0x7f..0x9f || c.code in 0x202a..0x202e || c.code in 0x2066..0x2069

    @Test
    fun `a hostile function name is harmless in every output`() {
        val bundle = Files.readAllBytes(CliFx.repoRoot.resolve("fixtures").resolve("hostile-react-native").resolve("hostile.hbc"))
        val s = scan("hostile.apk", BaseApp.apk().add("assets/index.android.bundle", bundle).build())
        val findings = StrictCsv.parse(s.files.getValue("internal/findings.csv"))
        val cells = findings.flatten()
        assertTrue(cells.any { "assets/index.android.bundle =HYPERLINK(" in it }, "the name is not in the evidence: $cells")
        for ((file, bytes) in s.files) {
            val text = bytes.toString(Charsets.UTF_8)
            assertTrue("A".repeat(101) !in text, "$file: the name is not cut")
            assertTrue("go\");" !in text, "$file: ';' of the name stays")
            when {
                file.endsWith(".csv") -> {
                    val all = StrictCsv.parse(bytes).flatten()
                    assertEquals(emptyList(), all.filter { it.isNotEmpty() && it[0] in "=+-@" }, "$file: formula cell")
                    assertEquals(emptyList(), all.filter { cell -> cell.any(::unsafe) }, "$file: control characters")
                }
                file.endsWith(".html") -> {
                    assertEquals(0, StrictHtml.all(StrictHtml.parse(text), "img").size, "$file: markup from the name")
                    assertTrue(text.none(::unsafe), "$file: control characters")
                }
                file.endsWith(".xlsx") -> assertTrue(StrictXlsx.sheets(bytes).values.flatten().flatten().none { c -> c.any(::unsafe) }, file)
                // JSON keeps the text as data, escaped by its own rules.
                file.endsWith(".json") -> assertTrue(text.none { it.code < 32 && it !in "\t\r\n" }, "$file: raw control characters")
                else -> assertTrue(text.none(::unsafe), "$file: control characters")
            }
        }
        assertTrue(s.console.none(::unsafe), "console: control characters")
    }

    @Test
    fun `an unknown crypto-js build in an AAR is noted in the CSV files of the library`() {
        val bundle = Files.readAllBytes(
            CliFx.repoRoot.resolve("analyzers").resolve("src").resolve("test").resolve("resources")
                .resolve("js-libraries").resolve("own").resolve("96-attack-unknown-build.hbc"),
        )
        val s = scan("unknown.aar", aar().add("assets/index.android.bundle", bundle).build())
        val note = "crypto-js is in this React Native bundle, but this build of it is not one CBOMatic knows"
        for (file in listOf("submission/certin-algorithms.csv", "submission/certin-keys.csv")) {
            assertTrue(note in s.files.getValue(file).toString(Charsets.UTF_8), "$file: no note")
        }
    }

    @Test
    fun `an AAR with React Native only in jni is not FULL`() {
        val s = scan("native.aar", aar().add("jni/arm64-v8a/libhermes.so", ElfBuilder().build()).build())
        val cbom = s.files.getValue("submission/cbom.cdx.json").toString(Charsets.UTF_8)
        assertTrue("cbomatic:coverageSignal:FRAMEWORK-RN" in cbom, cbom)
        assertTrue("REDUCED" == Regex("coverageLevel\",\\s*\"value\"\\s*:\\s*\"([A-Z]+)").find(cbom)?.groupValues?.get(1), cbom)
    }
}
