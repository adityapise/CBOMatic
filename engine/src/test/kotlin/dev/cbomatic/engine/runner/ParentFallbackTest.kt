package dev.cbomatic.engine.runner

import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.WorkUnit
import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.io.TempDir
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ParentFallbackTest {
    @TempDir
    lateinit var root: Path

    private fun unit(key: String) = WorkUnit("dex", key, listOf(EntryRef("", key, 10, 5, 8, 1)), weightBytes = 10)

    private fun spool(tmp: Path, done: List<String>, planned: List<String>?) {
        val w = SpoolWriter(tmp.resolve(Spool.DIR), 1L shl 30)
        planned?.let { w.writeUnits(it.map(::unit)) }
        done.forEach {
            w.writeResult(SpoolRecord(analyzerId = "dex", analyzerVersion = 1, unitKey = it, status = UnitStatus.OK,
                result = AnalyzerResult(emptyList(), listOf(CoverageSignal("DONE", it, null, emptyList())), emptyList())))
        }
    }

    private fun fallback(
        outcome: ChildOutcome,
        tail: PipelineTail = OutputPipelineTail(),
        planned: List<String>? = listOf("classes.dex", "classes2.dex"),
        anomalous: Boolean = false,
    ): Pair<RunResult, Path> {
        val tmp = Files.createDirectories(root.resolve("cbomatic-tmp"))
        val out = Files.createDirectories(root.resolve("out"))
        spool(tmp, listOf("classes.dex"), planned)
        val input = inputFile(root, "app.apk")
        val r = ParentFallback(tail, LogSink.NONE).run(FallbackInput(TestOptions.run(input, out), "ab".repeat(32), tmp, outcome, anomalousInput = anomalous))
        return r to out
    }

    @Test
    fun `a forced anomalous input stays flagged in the partial outputs`() {
        val (_, out) = fallback(ChildOutcome.CRASHED, anomalous = true)
        assertTrue(Files.readString(out.resolve("submission/cbom.cdx.json")).contains("\"cbomatic:anomalousInput\""))
        val codes = OutputAsserts.summary(out)["coverage"]!!.jsonObject["signals"]!!.jsonArray.map { it.jsonObject["code"]!!.jsonPrimitive.content }
        assertTrue("ANOMALOUS-INPUT" in codes, codes.toString())
    }

    @Test
    fun `units without a spool file become diagnostics and finished units are kept`() {
        val (r, out) = fallback(ChildOutcome.CRASHED)
        assertEquals(4, r.exitCode)
        assertEquals(listOf("PARTIAL"), r.exitReasons)
        val s = OutputAsserts.summary(out)
        assertFalse(s["run"]!!.jsonObject["scanComplete"]!!.jsonPrimitive.boolean)
        assertTrue(s["run"]!!.jsonObject["deterministic"]!!.jsonPrimitive.boolean)
        val d = s["diagnostics"]!!.jsonArray.single().jsonObject
        assertEquals("CRASHED", d["status"]!!.jsonPrimitive.content)
        assertEquals("[\"classes2.dex\"]", d["affectedFiles"].toString())
        val codes = s["coverage"]!!.jsonObject["signals"]!!.jsonArray.map { it.jsonObject["code"]!!.jsonPrimitive.content }
        assertTrue("DONE" in codes, codes.toString())
        assertTrue(r.warnings.any { it.startsWith("CBM-W010") })
        assertEquals("[\"PARTIAL\"]", s["exit"]!!.jsonObject["reasons"].toString())
        assertTrue("CBM-W010" in s["warnings"]!!.jsonArray.map { it.jsonObject["code"]!!.jsonPrimitive.content })
    }

    @Test
    fun `the fallback writes the real partial outputs and the result line`() {
        val (r, out) = fallback(ChildOutcome.CRASHED)
        val written = Files.walk(out).use { w -> w.filter { Files.isRegularFile(it) }.map { out.relativize(it).toString().replace('\\', '/') }.sorted().toList() }
        val expected = listOf(
            "READ-ME-FIRST.txt", "internal/findings.csv", "internal/report.html", "internal/report.md", "internal/summary.json",
            "submission/cbom.cdx.json", "submission/certin-algorithms.csv", "submission/certin-certificates.csv", "submission/certin-keys.csv",
            "submission/certin-product.csv", "submission/certin-protocols.csv", "submission/sbi-appendix-t.csv", "submission/submission.html",
        )
        assertEquals(expected, written)
        assertTrue(Files.readString(out.resolve(OutputPaths.README)).contains("PARTIAL SCAN"))
        assertTrue(Files.readString(out.resolve("internal/report.md")).startsWith("> Coverage: "))
        assertEquals(expected, OutputAsserts.summary(out)["outputs"]!!.jsonArray.map { it.jsonPrimitive.content })
        val line = r.resultLine ?: error("no result line")
        assertTrue(line.startsWith("CBOMatic: 0 assets, 0 critical, 0 high; coverage ") && "exit" !in line, line)
    }

    @Test
    fun `OOM carries the hint and timeout marks the run non-deterministic`() {
        val (oom, _) = fallback(ChildOutcome.OOM)
        assertTrue(oom.warnings.any { it.contains("try --jobs 1 or set CBOMATIC_HEAP=3g") })
        val (_, out) = fallback(ChildOutcome.TIMED_OUT)
        val run = OutputAsserts.summary(out)["run"]!!.jsonObject
        assertFalse(run["deterministic"]!!.jsonPrimitive.boolean)
        assertEquals("TIMED_OUT", OutputAsserts.summary(out)["diagnostics"]!!.jsonArray.single().jsonObject["status"]!!.jsonPrimitive.content)
    }

    @Test
    fun `a child that died before planning gives SCAN-ABORTED`() {
        val (r, out) = fallback(ChildOutcome.CRASHED, planned = null)
        assertEquals(4, r.exitCode)
        val codes = OutputAsserts.summary(out)["coverage"]!!.jsonObject["signals"]!!.jsonArray.map { it.jsonObject["code"]!!.jsonPrimitive.content }
        assertTrue("SCAN-ABORTED" in codes, codes.toString())
    }

    @Test
    fun `a failing tail gives summary json with PARENT_FALLBACK_FAILED and exit 3`() {
        val broken = object : PipelineTail {
            override val ownedFiles = OutputPipelineTail().ownedFiles
            override fun write(input: TailInput, outDir: Path): TailResult {
                OutputPipelineTail().write(input, outDir)
                throw IllegalStateException("simulated")
            }
        }
        val (r, out) = fallback(ChildOutcome.CRASHED, broken)
        assertEquals(3, r.exitCode)
        val s = OutputAsserts.summary(out)
        assertEquals(3, s["exit"]!!.jsonObject["code"]!!.jsonPrimitive.int)
        assertEquals("[\"PARENT_FALLBACK_FAILED\"]", s["exit"]!!.jsonObject["reasons"].toString())
        assertTrue(s["exit"]!!.jsonObject["meaning"]!!.jsonPrimitive.content.startsWith("internal error: "), s.toString())
        val left = Files.walk(out).use { w -> w.filter { Files.isRegularFile(it) }.map { it.fileName.toString() }.toList() }
        assertEquals(listOf("summary.json"), left, "files that state another exit code are deleted")
    }

    @Test
    fun `stale outputs of the tail are deleted first and no temp path is written`() {
        val out = Files.createDirectories(root.resolve("out"))
        Files.writeString(out.resolve(OutputPaths.README), "stale")
        val (_, o) = fallback(ChildOutcome.CRASHED)
        assertFalse(Files.readString(o.resolve(OutputPaths.README)).contains("stale"))
        OutputAsserts.assertNoAbsolutePaths(o, root)
    }
}
