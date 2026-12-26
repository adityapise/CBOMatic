package dev.cbomatic.engine.runner

import dev.cbomatic.api.Asset
import dev.cbomatic.api.CertRole
import dev.cbomatic.api.PinProps
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.Severity
import dev.cbomatic.engine.policy.Fx
import dev.cbomatic.engine.policy.InventoryPipeline
import dev.cbomatic.engine.policy.PipelineInput
import dev.cbomatic.engine.policy.PipelineOutput
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir

/** A.5 `assets-per-inventory`: the least severe assets are dropped first; the scan is then partial (`ASSET-CAP`). */
class AssetCapTest {
    @TempDir
    lateinit var dir: Path

    private val calls: List<RawFinding> = listOf(
        Fx.call("com.example.app.A", "AES/GCM/NoPadding"),
        Fx.call("com.example.app.B", "SHA-256", api = "MessageDigest.getInstance"),
        Fx.call("com.example.app.C", "ChaCha20-Poly1305"),
        Fx.call("com.example.app.D", "DES/CBC/PKCS5Padding"),
        Fx.trustAll("com.example.app.E"),
    )

    private fun run(findings: List<RawFinding>, cap: Int): PipelineOutput =
        InventoryPipeline(Fx.knowledge, Fx.normaliser, Fx.pack, Fx.defaults, 1000, cap)
            .run(PipelineInput(findings, emptyList(), Fx.product, Fx.options(), Fx.subject, Fx.asOf, null))

    private fun worst(a: Asset): Severity = a.ruleHits.minOfOrNull { it.severity } ?: Severity.INFO

    private fun prefixes(o: PipelineOutput) = o.assets.map { it.bomRef.substringBeforeLast(':') }

    @Test
    fun `the least severe assets go first, equal ones from the end of the bomRef order`() {
        assertEquals(listOf("alg:aes-gcm", "alg:chacha20-poly1305", "alg:des-cbc", "alg:sha-256", "proto:tls-platform"), prefixes(run(calls, 5)))
        assertEquals(listOf("alg:aes-gcm", "alg:chacha20-poly1305", "alg:des-cbc", "proto:tls-platform"), prefixes(run(calls, 4)))
        assertEquals(listOf("alg:des-cbc", "proto:tls-platform"), prefixes(run(calls, 2)))
        assertEquals(listOf("proto:tls-platform"), prefixes(run(calls, 1)), "CRITICAL before MEDIUM")
        assertEquals(listOf(0, 1, 3, 4), listOf(5, 4, 2, 1).map { run(calls, it).assetsDropped })
        assertEquals(prefixes(run(calls, 3)), prefixes(run(calls.reversed(), 3)), "independent of the order of the findings")
    }

    @Test
    fun `kept assets refer only to kept assets, at every cap`() {
        val signer = Fx.cert(Fx.certificate(Fx.rsaKeySpki(1024), cn = "Old"), CertRole.APK_SIGNER, analyzer = "signing", hint = "signing")
        val findings = calls + signer + Fx.pin("AAAA", Fx.caKey())
        val all = run(findings, Int.MAX_VALUE)
        assertTrue(all.assets.any { it.relations.isNotEmpty() } && all.assets.any { (it.props as? PinProps)?.matchedCertRef != null }, "nothing to prune")
        for (cap in 1..all.assets.size) {
            val o = run(findings, cap)
            assertEquals(cap, o.assets.size)
            assertEquals(all.assets.size - cap, o.assetsDropped)
            val refs = o.assets.map { it.bomRef }.toSet()
            val dropped = all.assets.filter { it.bomRef !in refs }
            assertTrue(dropped.all { d -> o.assets.all { worst(it) <= worst(d) } }, "cap $cap drops a more severe asset")
            for (a in o.assets) {
                val targets = a.relations.values.flatten() + listOfNotNull((a.props as? PinProps)?.matchedCertRef, a.statusInheritedFrom)
                assertEquals(emptyList(), targets.filter { it !in refs }, "cap $cap, ${a.bomRef}")
                assertEquals(all.assets.single { it.bomRef == a.bomRef }.status, a.status, "the status is the one in the full inventory")
            }
        }
    }

    private fun collected() = ResultCollector(1000, 100).apply { addFindings(calls, FindingSource("dex", "classes.dex")) }

    @Test
    fun `above the cap - ASSET-CAP diagnostic, signal, warning, partial scan and exit 4`() {
        val w = TailFx.write(collected(), dir, maxAssets = 2)
        assertEquals(listOf("ASSET-CAP BUDGET_EXCEEDED"), w.diagnostics)
        assertTrue("LIMIT-HIT: ASSET-CAP: 3 assets dropped above the asset cap" in w.signals, w.signals.toString())
        assertTrue("3 assets dropped above the asset cap" in w.report)
        val warning = "CBM-W010 - partial scan, so some results are missing: 3 assets above the asset cap are not listed. See the Coverage section."
        assertTrue(warning in w.result.warnings, w.result.warnings.toString())
        assertEquals(4, w.result.exitCode)
        assertFalse(w.result.scanComplete)
        assertTrue("alg:des-cbc" in w.cbom && "alg:aes-gcm" !in w.cbom)
    }

    @Test
    fun `at the cap nothing is reported`() {
        val w = TailFx.write(collected(), dir, maxAssets = calls.size)
        assertEquals(emptyList(), w.diagnostics)
        assertTrue(w.signals.none { "ASSET-CAP" in it }, w.signals.toString())
        assertEquals(0, w.result.exitCode)
        assertTrue(w.result.scanComplete)
    }

    @Test
    fun `the bundled cap is 50 000 assets`() {
        assertEquals(50_000, TestOptions.defaults.settings().objectLimits.assetsPerInventory)
    }
}
