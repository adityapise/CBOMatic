package dev.cbomatic.cli

import dev.cbomatic.engine.runner.ChildOutcome
import dev.cbomatic.engine.runner.RunResult
import dev.cbomatic.engine.runner.UsageException
import dev.cbomatic.fixtures.ZipBuilder
import dev.cbomatic.outputs.DefaultOutputSuite
import java.nio.file.Files
import java.nio.file.Path
import java.time.LocalDate
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir

/** §8.1 output folder rules: default name, `_n`, `-o` must be new or empty, `--force` only for CBOMatic's own files. */
class OutputFolderTest {
    @TempDir
    lateinit var dir: Path

    private val folder = OutputFolder(DefaultOutputSuite().ownedFiles.toSet())
    private val day = LocalDate.parse("2027-04-16")

    @Test
    fun `default name - appId, versionCode, local date`() {
        assertEquals("com.example.pay_420_20270416", folder.defaultName("com.example.pay", 420, "app.apk", day))
    }

    @Test
    fun `unknown appId uses the input base name, unknown versionCode 0, unsafe characters and length`() {
        assertEquals("my_app_v2_0_20270416", folder.defaultName(null, null, "my app v2.apk", day))
        assertEquals("a_b_c_7_20270416", folder.defaultName("a/b\\c", 7, "x.apk", day))
        assertEquals(80, folder.defaultName("x".repeat(200), 1, "x.apk", day).length)
    }

    @Test
    fun `an existing folder gets _2, then _3`() {
        val root = dir.resolve("cbomatic-out")
        repeat(3) { i ->
            val staging = folder.staging(root)
            Files.createDirectories(staging)
            val final = folder.finishDefault(staging, "app_1_20270416")
            assertEquals(if (i == 0) "app_1_20270416" else "app_1_20270416_${i + 1}", final.fileName.toString())
            assertFalse(Files.exists(staging))
        }
    }

    @Test
    fun `-o to a new or empty folder is fine`() {
        folder.prepareExplicit(dir.resolve("new"), force = false)
        Files.createDirectories(dir.resolve("empty"))
        folder.prepareExplicit(dir.resolve("empty"), force = false)
    }

    @Test
    fun `-o to a non-empty folder is CBM-E006`() {
        val out = Files.createDirectories(dir.resolve("out"))
        Files.writeString(out.resolve("READ-ME-FIRST.txt"), "old")
        val e = assertFailsWith<UsageException> { folder.prepareExplicit(out, force = false) }
        assertEquals("CBM-E006", e.code)
    }

    @Test
    fun `-o to a file is CBM-E006`() {
        val f = Files.writeString(dir.resolve("file.txt"), "x")
        assertEquals("CBM-E006", assertFailsWith<UsageException> { folder.prepareExplicit(f, force = true) }.code)
    }

    @Test
    fun `--force deletes only CBOMatic's own files`() {
        val out = Files.createDirectories(dir.resolve("out"))
        val own = listOf("READ-ME-FIRST.txt", "submission/cbom.cdx.json", "internal/summary.json", "internal/scan.log", "com.x_1.0_cbom.zip", "internal/report.md.part")
        own.forEach { p ->
            val f = out.resolve(p)
            Files.createDirectories(f.parent)
            Files.writeString(f, "old")
        }
        folder.prepareExplicit(out, force = true)
        assertTrue(Files.list(out).use { it.toList() }.isEmpty())
    }

    @Test
    fun `discard after a failed run keeps what CBOMatic did not write`() {
        val out = Files.createDirectories(dir.resolve("out"))
        val foreign = listOf("notes.txt", "submission/cover-letter.docx", "submission/submission.html/keep")
        for (p in listOf("READ-ME-FIRST.txt", "submission/cbom.cdx.json", "internal/report.md.part") + foreign) {
            val f = out.resolve(p)
            Files.createDirectories(f.parent)
            Files.writeString(f, "x")
        }
        folder.discard(out)
        assertEquals(foreign, HostileScan.files(out))
        assertFalse(Files.exists(out.resolve("internal")))
        folder.discard(dir.resolve("missing"))
    }

    @Test
    fun `--force with a foreign file is CBM-E006 and deletes nothing`() {
        val out = Files.createDirectories(dir.resolve("out"))
        Files.writeString(out.resolve("READ-ME-FIRST.txt"), "old")
        Files.createDirectories(out.resolve("submission"))
        Files.writeString(out.resolve("submission").resolve("cover-letter.docx"), "mine")
        val e = assertFailsWith<UsageException> { folder.prepareExplicit(out, force = true) }
        assertEquals("CBM-E006", e.code)
        assertTrue(e.message.orEmpty().contains("cover-letter.docx"), e.message)
        assertTrue(Files.exists(out.resolve("READ-ME-FIRST.txt")))
    }

    @Test
    fun `through the CLI - non-empty -o is CBM-E006 exit 2, nothing on stdout`() {
        val out = Files.createDirectories(dir.resolve("out"))
        Files.writeString(out.resolve("notes.txt"), "x")
        for (force in listOf(false, true)) {
            val args = listOfNotNull("scan", CliFx.smallApk.toString(), "-o", "out", if (force) "--force" else null).toTypedArray()
            val (code, rec) = CliFx.real(dir, *args)
            assertEquals(2, code, rec.errText)
            assertTrue(rec.errText.startsWith("CBM-E006 - the output folder cannot be used"), rec.errText)
            assertTrue(rec.out.isEmpty())
        }
    }

    /** `out` as an earlier scan left it. */
    private fun oldOutputs(): Path {
        val out = dir.resolve("out")
        for (p in listOf("READ-ME-FIRST.txt", "submission/cbom.cdx.json", "internal/scan.log")) {
            Files.createDirectories(out.resolve(p).parent)
            Files.writeString(out.resolve(p), "old")
        }
        return out
    }

    @Test
    fun `through the CLI - --force and an input that fails with exit 2 leaves no empty folder`() {
        Files.writeString(dir.resolve("notes.apk"), "hello")
        Files.write(dir.resolve("sdk.aar"), ZipBuilder().add("AndroidManifest.xml", byteArrayOf(1)).add("classes.jar", byteArrayOf(2)).build())
        for (input in listOf("notes.apk", "sdk.aar")) {
            val out = oldOutputs()
            val (code, rec) = CliFx.real(dir, "scan", input, "-o", "out", "--force")
            assertEquals(2, code, rec.errText)
            assertFalse(Files.exists(out), "$input: ${rec.errText}")
        }
    }

    @Test
    fun `through the CLI - --force and exit 3 before any output leaves no empty folder`() {
        val apk = Files.write(dir.resolve("app.apk"), byteArrayOf(1))
        val runners = listOf(
            ScanRunner { o, _, _ ->
                Files.createDirectories(o.outDir.resolve("internal"))
                RunResult(3, listOf("OUTPUT_NOT_WRITABLE"), ChildOutcome.OK, emptyList(), errorCode = "CBM-E010", errorPath = "internal/report.md")
            },
            ScanRunner { _, _, _ -> error("boom") },
        )
        for (runner in runners) {
            val out = oldOutputs()
            val rec = CliFx.Recorded()
            val executor = DefaultScanExecutor(rec.console, CliFx.clock, dir, runner)
            assertEquals(3, Cli(rec.console, CliFx.clock, dir, { null }, executor).run(arrayOf("scan", apk.toString(), "-o", "out", "--force")))
            assertFalse(Files.exists(out), rec.errText)
        }
    }

    @Test
    fun `removeIfEmpty keeps a folder with content, the working directory and its parents`() {
        val out = Files.createDirectories(dir.resolve("out"))
        folder.removeIfEmpty(out, cwd = out)
        folder.removeIfEmpty(out, cwd = out.resolve("deeper"))
        assertTrue(Files.isDirectory(out))
        val note = Files.writeString(out.resolve("notes.txt"), "mine")
        folder.removeIfEmpty(out, cwd = dir)
        assertTrue(Files.exists(note))
        Files.delete(note)
        folder.removeIfEmpty(out, cwd = dir)
        assertFalse(Files.exists(out))
        folder.removeIfEmpty(out, cwd = dir)
    }
}
