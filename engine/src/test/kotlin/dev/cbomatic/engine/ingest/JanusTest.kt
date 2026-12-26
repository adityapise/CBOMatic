package dev.cbomatic.engine.ingest

import dev.cbomatic.engine.coverage.CoverageCalculator
import dev.cbomatic.engine.ingest.IngestTestSupport.open
import dev.cbomatic.engine.ingest.IngestTestSupport.rejected
import dev.cbomatic.engine.ingest.IngestTestSupport.write
import dev.cbomatic.engine.runner.ChildJvmRunner
import dev.cbomatic.engine.runner.OutputAsserts
import dev.cbomatic.engine.runner.PrivateTempDirProvider
import dev.cbomatic.engine.runner.TestOptions
import dev.cbomatic.engine.runner.UsageException
import dev.cbomatic.fixtures.ZipBuilder
import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.io.TempDir
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class JanusTest {
    @TempDir
    lateinit var dir: Path

    private val dexPreamble = "dex\n035\u0000".toByteArray() + ByteArray(104)

    private fun janus() = write(dir, ZipBuilder.minimalApk().apply { preamble = dexPreamble }, "janus.apk")

    @Test
    fun `the check is on the first 4 bytes only`() {
        assertTrue(JanusCheck.isPolyglot("dex\n039".toByteArray()))
        assertFalse(JanusCheck.isPolyglot("dex".toByteArray()))
        assertFalse(JanusCheck.isPolyglot("PK\u0003\u0004".toByteArray()))
    }

    @Test
    fun `without --force-anomalous a Janus file is CBM-E005 naming the rule`() {
        val e = rejected(janus(), "CBM-E005", "ZIP-PREAMBLE")
        assertTrue(e.message!!.contains("FIND-JANUS-POLYGLOT"))
    }

    @Test
    fun `with --force-anomalous the raw finding is reported and the scan continues`() {
        open(janus(), force = true).use { o ->
            val f = assertNotNull(o.result.janus)
            assertEquals("JANUS", f.code)
            assertEquals(0L, f.loc.offset)
            assertTrue(o.result.anomalousInput)
            assertEquals(3, o.archive.entries.size)
        }
        open(write(dir, ZipBuilder.minimalApk(), "clean.apk")).use { assertNull(it.result.janus) }
    }

    @Tag("slow")
    @Test
    fun `end to end - forced scan keeps the finding, flags the input and exits 0`() {
        val out = dir.resolve("out")
        val opts = TestOptions.run(janus(), out, options = mapOf("force-anomalous" to "true"))
        val r = ChildJvmRunner(tempDirs = PrivateTempDirProvider(Files.createDirectories(dir.resolve("t")))).run(opts)
        assertEquals(0, r.exitCode)
        // summary.json follows A.9 since P19a (no finding count, no anomalousInput key): the flag is the CBOM metadata
        // property (§8.2), the warning code and the coverage signal are in summary.json. The raw finding only becomes
        // the FIND-JANUS-POLYGLOT hit on the APK-signing asset, which needs the signing analyzer (not on this class
        // path); the hit itself is tested by DefaultPackRulesTest (policy/FIND-JANUS-POLYGLOT.yaml).
        val s = OutputAsserts.summary(out)
        assertEquals(0, s["exit"]!!.jsonObject["code"]!!.jsonPrimitive.int)
        assertTrue("CBM-W008" in s["warnings"]!!.jsonArray.map { it.jsonObject["code"]!!.jsonPrimitive.content }, s["warnings"].toString())
        val signals = s["coverage"]!!.jsonObject["signals"]!!.jsonArray.map { it.jsonObject["code"]!!.jsonPrimitive.content }
        assertTrue(CoverageCalculator.ANOMALOUS_INPUT in signals, signals.toString())
        val props = Json.parseToJsonElement(Files.readString(out.resolve("submission/cbom.cdx.json")))
            .jsonObject["metadata"]!!.jsonObject["properties"]!!.jsonArray.map { it.jsonObject }
        assertTrue(props.any { it["name"]!!.jsonPrimitive.content == "cbomatic:anomalousInput" && it["value"]!!.jsonPrimitive.content == "true" })
        val e = assertFailsWith<UsageException> {
            ChildJvmRunner(tempDirs = PrivateTempDirProvider(dir.resolve("t"))).run(TestOptions.run(janus(), dir.resolve("out2")))
        }
        assertEquals("CBM-E005", e.code)
        assertFalse(Files.exists(dir.resolve("out2")), "exit 2 writes no outputs")
    }
}
