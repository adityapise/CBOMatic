package dev.cbomatic.engine.runner

import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.Collections
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.io.TempDir
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Real child JVMs started from the test JVM; the fake analyzers come from the test classpath. */
@Tag("slow")
class ChildJvmRunnerTest {
    @TempDir
    lateinit var root: Path

    private val logLines: MutableList<String> = Collections.synchronizedList(mutableListOf())
    private val temps = Files.createTempDirectory("p03a-temps")

    private fun runner() = ChildJvmRunner(tempDirs = PrivateTempDirProvider(temps), log = { logLines += it })

    private fun scan(name: String, timeout: Duration? = null, heap: String? = null): Pair<RunResult, Path> {
        val input = inputFile(Files.createDirectories(root.resolve("in")), name)
        val out = root.resolve("out-$name")
        return runner().run(TestOptions.run(input, out, timeout = timeout, heap = heap)) to out
    }

    private fun signals(out: Path) = OutputAsserts.summary(out)["coverage"]!!.jsonObject["signals"]!!.jsonArray.map {
        it.jsonObject["code"]!!.jsonPrimitive.content + ":" + it.jsonObject["detail"]!!.jsonPrimitive.content
    }

    private fun diagnostics(out: Path) = OutputAsserts.summary(out)["diagnostics"]!!.jsonArray.map {
        val o = it.jsonObject
        "${o["analyzer"]!!.jsonPrimitive.content} ${o["code"]!!.jsonPrimitive.content} ${o["status"]!!.jsonPrimitive.content} ${o["affectedFiles"]}"
    }

    private fun scanComplete(out: Path) = OutputAsserts.summary(out)["run"]!!.jsonObject["scanComplete"]!!.jsonPrimitive.boolean

    private fun assertTempGone() = assertEquals(0L, Files.list(temps).use { it.count() }, "temp folder left behind")

    @Test
    fun `a clean scan exits 0 with every unit kept`() {
        val (r, out) = scan("clean.apk")
        assertEquals(ChildOutcome.OK, r.outcome)
        assertEquals(0, r.exitCode)
        assertEquals(listOf("DONE-fake-ok:classes.dex", "DONE-fake-ok:classes2.dex"), signals(out))
        assertTrue(scanComplete(out))
        assertTempGone()
    }

    @Test
    fun `an analyzer that throws fails only its unit`() {
        val (r, out) = scan("case-throw.apk")
        assertEquals(ChildOutcome.OK, r.outcome)
        assertEquals(4, r.exitCode)
        assertEquals(listOf("PARTIAL"), r.exitReasons)
        assertEquals(listOf("fake-throw UNIT-FAILED FAILED [\"classes2.dex\"]"), diagnostics(out))
        assertTrue("DONE-fake-throw:classes.dex" in signals(out))
        assertTrue("DONE-fake-ok:classes2.dex" in signals(out))
        assertFalse(scanComplete(out))
        assertFalse(Files.readString(out.resolve(OutputPaths.SUMMARY)).contains("boom"), "exception text copied")
        OutputAsserts.assertNoAbsolutePaths(out, root, temps)
    }

    @Test
    fun `a StackOverflowError fails only its unit`() {
        val (r, out) = scan("case-so.apk")
        assertEquals(ChildOutcome.OK, r.outcome)
        assertEquals(listOf("fake-so UNIT-STACK-OVERFLOW FAILED [\"classes2.dex\"]"), diagnostics(out))
        assertTrue("DONE-fake-so:classes.dex" in signals(out))
        assertFalse(scanComplete(out))
    }

    @Test
    fun `facts published by a failed unit are withdrawn`() {
        val (_, out) = scan("case-facts.apk")
        assertTrue("FACT-ABSENT:classes.dex" in signals(out), signals(out).toString())
        assertTrue(diagnostics(out).any { it.startsWith("fake-pub UNIT-FAILED FAILED") })
    }

    @Test
    fun `child OOM gives a partial result with the heap hint`() {
        val (r, out) = scan("case-oom.apk", heap = "64m")
        assertEquals(ChildOutcome.OOM, r.outcome)
        assertEquals(4, r.exitCode)
        assertTrue(r.warnings.any { it.contains("try --jobs 1 or set CBOMATIC_HEAP=3g") }, r.warnings.toString())
        assertTrue(diagnostics(out).any { it.startsWith("fake-oom CHILD-OOM OOM") }, diagnostics(out).toString())
        assertFalse(scanComplete(out))
        assertTrue(Files.readString(out.resolve(OutputPaths.README)).contains("PARTIAL SCAN"))
        // The fallback writes the real partial outputs (P19a), not a stub.
        listOf("internal/report.md", "submission/cbom.cdx.json", "internal/findings.csv").forEach {
            assertTrue(Files.isRegularFile(out.resolve(it)), "missing $it")
        }
        OutputAsserts.assertNoAbsolutePaths(out, root, temps)
        assertTempGone()
    }

    @Test
    fun `timeout kills the child and its descendants and marks the run non-deterministic`() {
        val started = System.nanoTime()
        val (r, out) = scan("case-sleep.apk", timeout = Duration.ofSeconds(3))
        assertEquals(ChildOutcome.TIMED_OUT, r.outcome)
        assertTrue(Duration.ofNanos(System.nanoTime() - started) < Duration.ofSeconds(30))
        val pid = logLines.firstNotNullOf { Regex("grandchild-pid (\\d+)").find(it)?.groupValues?.get(1)?.toLong() }
        Thread.sleep(500)
        assertFalse(ProcessHandle.of(pid).map { it.isAlive }.orElse(false), "grandchild $pid still alive")
        val s = OutputAsserts.summary(out)
        assertFalse(s["run"]!!.jsonObject["deterministic"]!!.jsonPrimitive.boolean)
        assertTrue(diagnostics(out).any { it.startsWith("fake-sleep CHILD-TIMEOUT TIMED_OUT") }, diagnostics(out).toString())
        OutputAsserts.assertNoAbsolutePaths(out, root, temps)
    }

    @Test
    fun `log lines from the child have the temp path rewritten`() {
        val tmp = temps.resolve("x")
        val red = TempPathRedactor(tmp)
        val abs = tmp.toAbsolutePath().toString()
        assertEquals("at <tmp>/spool and <tmp>", red.redact("at ${abs.replace('\\', '/')}/spool and $abs"))
    }

    @Test
    fun `child args follow A_5`() {
        val lines = ChildArgs.lines(Path.of("C:\\t\\x"), "2g", "C:\\a.jar;C:\\b.jar")
        assertEquals("-Xmx2g", lines[0])
        assertTrue("-XX:+ExitOnOutOfMemoryError" in lines && "--enable-native-access=ALL-UNNAMED" in lines)
        assertTrue(lines.none { it.contains('\\') }, lines.toString())
        assertEquals(ChildArgs.MAIN_CLASS, lines[lines.size - 2])
        assertTrue(lines.last().endsWith("/job.json\""))
    }

    @Test
    fun `a bad CBOMATIC_HEAP is a usage error`() {
        val e = kotlin.runCatching { scan("clean.apk", heap = "lots") }.exceptionOrNull()
        assertTrue(e is UsageException && e.code == "CBM-E012", e.toString())
    }
}
