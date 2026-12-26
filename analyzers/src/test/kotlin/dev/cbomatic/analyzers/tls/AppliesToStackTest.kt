package dev.cbomatic.analyzers.tls

import dev.cbomatic.analyzers.native.FingerprintHit
import dev.cbomatic.analyzers.tls.TlsTestSupport.dexFacts
import dev.cbomatic.analyzers.tls.TlsTestSupport.manifests
import dev.cbomatic.analyzers.tls.TlsTestSupport.model
import dev.cbomatic.analyzers.tls.TlsTestSupport.nativeLib
import dev.cbomatic.analyzers.tls.TlsTestSupport.richNsc
import dev.cbomatic.analyzers.tls.TlsTestSupport.run
import dev.cbomatic.analyzers.tls.TlsTestSupport.table
import dev.cbomatic.api.InputFact
import dev.cbomatic.api.PinFound
import dev.cbomatic.api.ProtocolConfigFound
import dev.cbomatic.api.RawFinding
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json

/** §5.3 stack scope and NFR-9: NSC assets apply to the platform stack only; nothing claims a TLS version for it. */
class AppliesToStackTest {
    private val flutter = listOf(nativeLib("lib/arm64-v8a/libflutter.so", "flutter-engine", FingerprintHit("boringssl", null)))

    @Test
    fun `every NSC-derived protocol finding has appliesToStack platform`() {
        val f = run(manifests(model(), table("" to richNsc()))).result.findings
        val nsc = f.filterIsInstance<ProtocolConfigFound>().filter { it.analyzer == TlsAnalyzer.ID && it.stack == TlsStacks.PLATFORM }
        assertEquals(3, nsc.size)
        assertTrue(nsc.all { it.appliesToStack == TlsStacks.PLATFORM })
        assertTrue(f.filterIsInstance<PinFound>().all { it.source == NscFindings.SOURCE })
    }

    @Test
    fun `Flutter with NSC pins and no platform HTTP client - note present, pins not credited`() {
        val r = run(manifests(model(), table("" to richNsc())), dex = listOf(dexFacts(httpClients = emptySet())), native = flutter)
        assertEquals(listOf(TlsAnalyzer.NSC_SCOPE), r.result.coverageSignals.map { it.code })
        val fact = r.result.findings.filterIsInstance<InputFact>().single { it.code == TlsAnalyzer.PINS_NOT_CREDITED }
        assertEquals(TlsAnalyzer.PINS_NOT_CREDITED_NOTE, fact.detail)
        val tls = r.ctx.fact(TlsAnalyzer.TLS_FACTS)!!
        assertEquals(3, tls.nscPins)
        assertFalse(tls.pinsCredited)
    }

    @Test
    fun `Flutter app that also has OkHttp - note present, pins credited`() {
        val r = run(manifests(model(), table("" to richNsc())), dex = listOf(dexFacts(httpClients = setOf("okhttp3"))), native = flutter)
        assertEquals(listOf(TlsAnalyzer.NSC_SCOPE), r.result.coverageSignals.map { it.code })
        assertTrue(r.result.findings.none { it is InputFact && it.code == TlsAnalyzer.PINS_NOT_CREDITED })
        assertTrue(r.ctx.fact(TlsAnalyzer.TLS_FACTS)!!.pinsCredited)
    }

    @Test
    fun `no produced text claims uses TLS 1_3 for the platform stack`() {
        val runs = listOf(
            run(manifests(model(), table("" to richNsc())), native = flutter),
            run(manifests(model(minSdk = 29, targetSdk = 36, nsc = null), null)),
        )
        for (r in runs) {
            val platform = r.result.findings.filterIsInstance<ProtocolConfigFound>().filter { it.stack == TlsStacks.PLATFORM }
            assertTrue(platform.isNotEmpty())
            assertTrue(platform.all { it.versions == null && it.cipherSuites == null && it.tlsGroups == null })
            val text = Json.encodeToString(ListSerializer(RawFinding.serializer()), r.result.findings) +
                r.result.coverageSignals.joinToString { it.detail }
            for (claim in listOf(Regex("uses TLS", RegexOption.IGNORE_CASE), Regex("PQ TLS", RegexOption.IGNORE_CASE), Regex("quantum-safe", RegexOption.IGNORE_CASE))) {
                assertFalse(claim.containsMatchIn(text), "produced text matches $claim")
            }
        }
    }
}
