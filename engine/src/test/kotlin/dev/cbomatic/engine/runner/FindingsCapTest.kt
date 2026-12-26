package dev.cbomatic.engine.runner

import dev.cbomatic.api.AlgFlag
import dev.cbomatic.api.CertificateFound
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.InputFact
import dev.cbomatic.api.Location
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.Usage
import dev.cbomatic.engine.merge.Merger
import dev.cbomatic.engine.policy.Fx
import java.nio.file.Files
import java.nio.file.Path
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.io.TempDir

/** A.5 `findings-per-scan`: the first findings in a fixed order are kept, the rest are counted and reported. */
class FindingsCapTest {
    @TempDir
    lateinit var dir: Path

    private class Batch(val source: FindingSource, val findings: List<RawFinding>)

    private val algorithms = listOf("AES/GCM/NoPadding", "DES/CBC/PKCS5Padding", "RSA/ECB/PKCS1Padding", "ChaCha20-Poly1305")

    /** Ten units with twelve calls each, in classes whose names do not follow the unit order. */
    private fun batches(): List<Batch> = (0 until 10).map { u ->
        val calls = (0 until 12).map { i -> Fx.call("com.example.app.C${(u * 7 + i * 3) % 10}", algorithms[(u + i) % 4], offset = i.toLong()) }
        Batch(FindingSource("dex", "unit$u"), calls)
    }

    private fun collect(cap: Int, batches: List<Batch>): ResultCollector =
        ResultCollector(cap, 100).apply { batches.forEach { addFindings(it.findings, it.source) } }

    @Test
    fun `at the cap the findings stay in arrival order and nothing is counted`() {
        val c = collect(120, batches())
        assertEquals(0, c.findingsDropped)
        assertEquals(batches().flatMap { it.findings }, c.takeFindings())
    }

    @Test
    fun `above the cap the first by file, symbol and offset are kept, whatever order the units finish in`() {
        val all = batches().flatMap { b -> b.findings.map { b.source.unitKey to it } }
        val expected = all.sortedWith(compareBy({ it.second.loc.file }, { it.second.loc.symbol }, { it.second.loc.offset }, { it.first })).take(50).map { it.second }
        for (seed in 0 until 20) {
            val c = collect(50, batches().shuffled(Random(seed)))
            assertEquals(70, c.findingsDropped, "seed $seed")
            assertEquals(expected, c.takeFindings(), "seed $seed")
        }
    }

    @Test
    fun `library detections and input facts are kept before anything else`() {
        val fact = InputFact(Location("zz/late", null, null), null, Usage.CONFIG, Confidence.HIGH, "signing", "V1_ONLY", "")
        val owners = Batch(FindingSource("signing", "z"), listOf(Fx.lib("okhttp", "okhttp3", file = "zz/late.dex"), fact))
        val kept = collect(5, batches() + owners).takeFindings()
        assertEquals(5, kept.size)
        assertEquals(owners.findings.toSet(), kept.take(2).toSet())
    }

    @Test
    fun `a certificate stays next to its signature algorithm`() {
        val spki = Fx.ecKeySpki()
        fun unit(n: Int): Batch {
            val cert = Fx.cert(Fx.certificate(spki, cn = "C$n"), file = "assets/c$n.pem")
            val sig = Fx.call("x", "SHA256withRSA", api = Merger.SINK_CERT, flags = listOf(AlgFlag.SIGNATURE_CONTEXT)).copy(loc = cert.loc, analyzer = cert.analyzer)
            return Batch(FindingSource("material", "assets/c$n.pem"), listOf(cert, sig))
        }
        val kept = collect(6, (0 until 8).map(::unit).reversed()).takeFindings()
        assertEquals(listOf("c0", "c0", "c1", "c1", "c2", "c2"), kept.map { it.loc.file.orEmpty().substringAfter('/').substringBefore('.') })
        assertEquals(listOf(true, false, true, false, true, false), kept.map { it is CertificateFound })
    }

    @Test
    fun `the report and the summary say how many were dropped, and the scan is partial`() {
        val w = TailFx.write(collect(50, batches()), dir.resolve("a"))
        assertTrue("FINDINGS-CAPPED: 70 findings dropped above the findings cap" in w.signals, w.signals.toString())
        assertTrue("70 findings dropped above the findings cap" in w.report)
        val warning = "CBM-W010 - partial scan, so some results are missing: 70 findings above the finding cap are not listed. See the Coverage section."
        assertTrue(warning in w.result.warnings, w.result.warnings.toString())
        assertEquals(4 to listOf("PARTIAL"), w.result.exitCode to w.result.exitReasons)
        assertFalse(w.result.scanComplete)
        assertEquals("false", w.summary.getValue("run").jsonObject.getValue("scanComplete").jsonPrimitive.content)

        val again = TailFx.write(collect(50, batches().reversed()), dir.resolve("b"))
        val files = w.summary.getValue("outputs").jsonArray.map { it.jsonPrimitive.content }
        assertTrue(files.size > 10, files.toString())
        files.forEach { assertContentEquals(Files.readAllBytes(w.out.resolve(it)), Files.readAllBytes(again.out.resolve(it)), it) }
    }

    @Test
    fun `--allow-partial accepts dropped findings, the reason stays`() {
        val w = TailFx.write(collect(50, batches()), dir, allowPartial = true)
        assertEquals(0 to listOf("PARTIAL"), w.result.exitCode to w.result.exitReasons)
        assertFalse(w.result.scanComplete)
    }

    @Test
    fun `at the cap there is no signal`() {
        val w = TailFx.write(collect(120, batches()), dir)
        assertTrue(w.signals.none { it.startsWith("FINDINGS-CAPPED") }, w.signals.toString())
        assertEquals(0, w.result.exitCode)
        assertTrue(w.result.scanComplete)
    }
}
