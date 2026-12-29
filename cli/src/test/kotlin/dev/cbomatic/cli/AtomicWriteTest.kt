package dev.cbomatic.cli

import dev.cbomatic.engine.runner.AtomicFileWriter
import dev.cbomatic.engine.runner.ChildOutcome
import dev.cbomatic.engine.runner.OutputWriteException
import dev.cbomatic.engine.runner.RunResult
import dev.cbomatic.outputs.DefaultOutputSuite
import java.nio.file.AccessDeniedException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.io.TempDir

/** §8.1 atomic writes: temp name + rename; a locked target is retried 3 times, then CBM-E010, exit 3. */
class AtomicWriteTest {
    @TempDir
    lateinit var dir: Path

    @Test
    fun `writes through a part file and renames`() {
        val w = AtomicFileWriter(sleep = {})
        w.write(dir, "internal/summary.json", "{}".toByteArray())
        assertEquals("{}", Files.readString(dir.resolve("internal").resolve("summary.json")))
        assertFalse(Files.exists(dir.resolve("internal").resolve("summary.json.part")))
        assertEquals(1, w.lastAttempts)
    }

    @Test
    fun `locked target - first try plus 3 retries, then CBM-E010 and no part file left`() {
        val pauses = mutableListOf<Long>()
        val w = AtomicFileWriter(move = { _, to -> throw AccessDeniedException(to.toString()) }, sleep = { pauses += it })
        val e = assertFailsWith<OutputWriteException> { w.write(dir, "submission/cbom.cdx.json", "x".toByteArray()) }
        assertEquals("submission/cbom.cdx.json", e.relativePath)
        assertEquals(4, w.lastAttempts)
        assertEquals(List(3) { AtomicFileWriter.PAUSE_MS }, pauses)
        assertFalse(Files.exists(dir.resolve("submission").resolve("cbom.cdx.json.part")))
    }

    @Test
    fun `content that fails halfway leaves no part file and keeps the old target`() {
        val target = Files.writeString(dir.resolve("READ-ME-FIRST.txt"), "old")
        assertFailsWith<IllegalStateException> {
            AtomicFileWriter(sleep = {}).write(dir, "READ-ME-FIRST.txt") { out ->
                out.write(ByteArray(100_000))
                error("simulated")
            }
        }
        assertEquals("old", Files.readString(target))
        assertFalse(Files.exists(dir.resolve("READ-ME-FIRST.txt.part")))
    }

    @Test
    fun `a lock that clears on the second retry succeeds`() {
        var n = 0
        val w = AtomicFileWriter(move = { from, to ->
            if (++n < 3) throw AccessDeniedException(to.toString())
            Files.move(from, to)
        }, sleep = {})
        w.write(dir, "READ-ME-FIRST.txt", "ok".toByteArray())
        assertEquals(3, w.lastAttempts)
        assertEquals("ok", Files.readString(dir.resolve("READ-ME-FIRST.txt")))
    }

    @Test
    fun `through the CLI - a locked output is CBM-E010, exit 3, nothing on stdout`() {
        val apk = Files.write(dir.resolve("app.apk"), byteArrayOf(1))
        val rec = CliFx.Recorded()
        val runner = ScanRunner { _, _, _ ->
            RunResult(3, listOf("OUTPUT_NOT_WRITABLE"), ChildOutcome.OK, emptyList(), errorCode = "CBM-E010", errorPath = "submission/cbom.cdx.json")
        }
        val executor = DefaultScanExecutor(rec.console, CliFx.clock, dir, runner)
        val code = Cli(rec.console, CliFx.clock, dir, { null }, executor).run(arrayOf("scan", apk.toString()))
        assertEquals(3, code)
        assertTrue(rec.errText.lines().any { it.startsWith("CBM-E010 - an output file could not be written (often antivirus or OneDrive holding it): submission/cbom.cdx.json. ") }, rec.errText)
        assertTrue(rec.out.isEmpty())
    }

    @Test
    fun `through the CLI - a locked scan log after the scan is CBM-E010, exit 3`() {
        val apk = Files.write(dir.resolve("app.apk"), byteArrayOf(1))
        val rec = CliFx.Recorded()
        val runner = ScanRunner { o, _, _ ->
            Files.createDirectories(o.outDir)
            RunResult(0, emptyList(), ChildOutcome.OK, emptyList(), "CBOMatic: 0 assets, 0 critical, 0 high; coverage FULL")
        }
        val locked = AtomicFileWriter(move = { _, to -> throw AccessDeniedException(to.toString()) }, sleep = {})
        val executor = DefaultScanExecutor(rec.console, CliFx.clock, dir, runner, locked)
        val code = Cli(rec.console, CliFx.clock, dir, { null }, executor).run(arrayOf("scan", apk.toString(), "-o", "out"))
        assertEquals(3, code)
        assertTrue(rec.errText.contains("CBM-E010"), rec.errText)
        assertTrue("; coverage FULL; exit 3 - internal/scan.log could not be written; the CBOM and reports are complete -> " in rec.out.toString(), rec.out.toString())
    }

    /** A real scan of [app] into `out` with `--bundle`, where every file that [locked] accepts cannot be renamed into place. */
    private fun scanWithLocked(app: Path = CliFx.smallApk, vararg options: String, locked: (String) -> Boolean): CliFx.Recorded {
        val rec = CliFx.Recorded()
        val writer = AtomicFileWriter(
            move = { from, to ->
                if (locked(to.fileName.toString())) throw AccessDeniedException(to.toString())
                Files.move(from, to, StandardCopyOption.REPLACE_EXISTING)
            },
            sleep = {},
        )
        val executor = DefaultScanExecutor(rec.console, CliFx.clock, dir, files = writer)
        val code = Cli(rec.console, CliFx.clock, dir, { null }, executor).run(arrayOf("scan", app.toString(), "-o", "out", "--bundle", *options))
        assertEquals(3, code, rec.errText)
        assertEquals(1, rec.out.toString().trimEnd().lines().size, "one line on stdout: the outputs are there")
        CbomCheck.assertAllValid(dir)
        return rec
    }

    private val out: Path get() = dir.resolve("out")

    private fun assertComplete() = assertEquals(emptySet(), DefaultOutputSuite().ownedFiles.filterNot { "rbi-annex" in it || it.endsWith(".xlsx") }.toSet() - HostileScan.files(out).toSet(), "every output stays")

    /** Exit 3, its reason and the warning are in `summary.json`; the diagnostics entry names [missing]. */
    private fun assertNoted(vararg missing: String) {
        val text = Files.readString(out.resolve("internal/summary.json"))
        val summary = Json.parseToJsonElement(text).jsonObject
        val exit = summary.getValue("exit").jsonObject
        assertEquals("3", exit.getValue("code").jsonPrimitive.content)
        assertEquals("OUTPUT_NOT_WRITABLE", exit.getValue("reasons").jsonArray.last().jsonPrimitive.content)
        assertEquals(1, summary.getValue("warnings").jsonArray.count { it.jsonObject.getValue("code").jsonPrimitive.content == "CBM-W011" }, text)
        val entry = summary.getValue("diagnostics").jsonArray.map { it.jsonObject }.single { it["code"]?.jsonPrimitive?.content == "CBM-W011" }
        assertEquals(missing.toList(), entry.getValue("affectedFiles").jsonArray.map { it.jsonPrimitive.content })
    }

    @Test
    fun `after a finished scan - a locked scan log keeps the outputs and is named on stderr and in summary_json`() {
        val rec = scanWithLocked { it == "scan.log" }
        assertTrue("${W011}internal/scan.log. $ADVICE" in rec.errText.lines(), rec.errText)
        assertTrue(": internal/scan.log. " in rec.errText.lines().single { it.startsWith("CBM-E010") }, rec.errText)
        assertComplete()
        // Every output, and the submission.html already inside the zip, now gives exit 3 and the reason.
        ExitPlaces(out, 3).assertEverywhere(rec.out.toString(), rec.errText)
        val reason = "exit 3 - internal/scan.log could not be written; the CBOM and reports are complete"
        assertTrue(reason in rec.out.toString(), rec.out.toString())
        for (file in listOf("READ-ME-FIRST.txt", "submission/submission.html")) assertTrue(reason in Files.readString(out.resolve(file)), file)
        for (file in listOf("internal/report.md", "internal/report.html", "internal/summary.json")) {
            assertTrue(reason.removePrefix("exit 3 - ") in Files.readString(out.resolve(file)), file)
        }
        assertNoted("internal/scan.log")
        assertFalse(Files.exists(out.resolve("internal/scan.log")))
        assertEquals(1, HostileScan.files(out).count { it.endsWith(OutputFolder.BUNDLE_SUFFIX) })
    }

    @Test
    fun `after a finished scan - a locked bundle is also named in scan_log`() {
        val rec = scanWithLocked { it.endsWith(OutputFolder.BUNDLE_SUFFIX) }
        val warning = rec.errText.lines().single { it.startsWith("CBM-W011 ") }
        val name = warning.removePrefix(W011).removeSuffix(". $ADVICE")
        assertTrue(name.endsWith(OutputFolder.BUNDLE_SUFFIX), warning)
        assertComplete()
        assertNoted(name)
        val log = Files.readString(out.resolve("internal/scan.log")).lines()
        assertTrue(warning in log && log.any { it.startsWith("exit 3 - $name could not be written; ") && it.endsWith("OUTPUT_NOT_WRITABLE]") }, log.toString())
        ExitPlaces(out, 3).assertEverywhere(rec.out.toString(), rec.errText)
    }

    @Test
    fun `after a partial scan - a locked scan log does not hide that the scan is partial`() {
        val app = Files.write(dir.resolve("partial.apk"), GateApp.PARTIAL.build())
        val rec = scanWithLocked(app) { it == "scan.log" }
        ExitPlaces(out, 3).assertEverywhere(rec.out.toString(), rec.errText)
        val reason = "exit 3 - internal/scan.log could not be written; the other files were written, but the scan is partial; see Coverage"
        assertTrue(reason in rec.out.toString() && reason in Files.readString(out.resolve("READ-ME-FIRST.txt")), rec.out.toString())
        assertEquals(listOf("PARTIAL", "OUTPUT_NOT_WRITABLE"), SummaryView.read(out.resolve("internal/summary.json")).exitReasons)
    }

    @Test
    fun `after a finished scan - both files locked, and summary_json too`() {
        val rec = scanWithLocked { it == "scan.log" || it == "summary.json" || it.endsWith(OutputFolder.BUNDLE_SUFFIX) }
        val warnings = rec.errText.lines().filter { it.startsWith("CBM-W011 ") }
        assertEquals(3, warnings.size, rec.errText)
        assertTrue("${W011}internal/summary.json still shows the earlier result. $ADVICE" in warnings, "a file that cannot be corrected is named: $warnings")
        assertComplete()
        for (file in listOf("READ-ME-FIRST.txt", "submission/submission.html")) {
            assertTrue(Regex("exit 3 - \\S+_cbom\\.zip and internal/scan\\.log could not be written") in Files.readString(out.resolve(file)), file)
        }
    }

    private companion object {
        const val W011 = "CBM-W011 - the CBOM and reports are complete, but another file could not be written: "
        const val ADVICE = "Close programs using the folder and run again if you need the file."
    }
}
