package dev.cbomatic.analyzers.tls

import dev.cbomatic.analyzers.dex.DexTestSupport
import dev.cbomatic.analyzers.dex.sinks.SinkRules
import dev.cbomatic.analyzers.tls.TlsTestSupport.dexFacts
import dev.cbomatic.analyzers.tls.TlsTestSupport.manifests
import dev.cbomatic.analyzers.tls.TlsTestSupport.model
import dev.cbomatic.analyzers.tls.TlsTestSupport.run
import dev.cbomatic.api.CodeFinding
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.InputFact
import dev.cbomatic.api.Location
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.ProtocolConfigFound
import dev.cbomatic.api.Usage
import dev.cbomatic.fixtures.android.DexBuilder
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** §5.3 / A.16 `SSLContext` names and enabled protocols → `minExplicitVersion` (M0-10 F15; owner decision 19 Dec 2026). */
class OldProtocolTest {
    private fun call(name: String?, versions: List<String>? = null) = ProtocolConfigFound(
        Location("classes.dex", "Lcom/example/Net;->init()V", 4), OwnerHint.CodePackage("com.example.Net"), Usage.CALLED, Confidence.HIGH, "dex",
        versions, name, null, null, SinkRules.TLS_STACK, null, null, emptyList(),
    )

    private fun scan(minSdk: Int?, vararg calls: ProtocolConfigFound) =
        run(manifests(model(minSdk = minSdk, nsc = null), null), listOf(dexFacts(tls = calls.toList()))).result.findings

    private fun dexProto(minSdk: Int?, c: ProtocolConfigFound) = scan(minSdk, c).filterIsInstance<ProtocolConfigFound>().single { it.analyzer == "dex" }

    @Test
    fun `TLSv1 and TLSv1_1 - TLSv1 explicit on API 24-34 when minSdk is at most 34`() {
        for (name in listOf("TLSv1", "TLSv1.1", "tlsv1.1")) {
            val p = dexProto(24, call(name))
            assertEquals("TLSv1", p.minExplicitVersion, name)
            assertEquals("applies on API 24–34 devices", p.minExplicitScope)
            assertEquals(listOf("TLSv1", "TLSv1.1", "TLSv1.2"), p.versions, "zoo case 040 identity")
            assertEquals("applies on API 30–34 devices", dexProto(30, call(name)).minExplicitScope)
            assertNull(dexProto(35, call(name)).minExplicitVersion, "TLS 1.2 only on API 35+")
        }
    }

    @Test
    fun `SSL - SSLv3 on API 24-25 only, nothing from minSdk 26`() {
        val p = dexProto(24, call("SSL"))
        assertEquals("SSLv3", p.minExplicitVersion)
        assertEquals("applies on API 24–25 devices", p.minExplicitScope)
        assertEquals(listOf("SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2"), p.versions, "its own asset, not the platform default")
        val later = dexProto(26, call("SSL"))
        assertNull(later.minExplicitVersion, "alias of TLS from API 26")
        assertNull(later.versions)
    }

    @Test
    fun `SSLv3 - explicit with minSdk 25, INFO NoSuchAlgorithmException with minSdk 26`() {
        assertEquals("SSLv3", dexProto(25, call("SSLv3")).minExplicitVersion)
        val f = scan(26, call("SSLv3"))
        assertNull(f.filterIsInstance<ProtocolConfigFound>().single { it.analyzer == "dex" }.minExplicitVersion)
        val info = f.filterIsInstance<InputFact>().single { it.code == TlsAnalyzer.SSL_CONTEXT_UNAVAILABLE }
        assertEquals("SSLContext \"SSLv3\": throws NoSuchAlgorithmException on API 26+", info.detail)
        assertEquals("Lcom/example/Net;->init()V", info.loc.symbol)
    }

    @Test
    fun `TLS, Default, TLSv1_2, TLSv1_3 and unknown names - never lowered`() {
        for (name in listOf("TLS", "Default", "TLSv1.2", "TLSv1.3", "Foo")) {
            val f = scan(24, call(name))
            val p = f.filterIsInstance<ProtocolConfigFound>().single { it.analyzer == "dex" }
            assertNull(p.minExplicitVersion, name)
            assertNull(p.versions, "$name stays on the platform-default identity")
            assertTrue(f.filterIsInstance<InputFact>().none { it.code == TlsAnalyzer.SSL_CONTEXT_UNAVAILABLE }, name)
        }
    }

    @Test
    fun `setEnabledProtocols below 1_2 - lowest version, no device scope, 1_2 and up or runtime - none`() {
        val p = dexProto(30, call(null, listOf("TLSv1.2", "TLSv1.1", "TLSv1")))
        assertEquals("TLSv1", p.minExplicitVersion)
        assertNull(p.minExplicitScope)
        assertNull(dexProto(24, call(null, listOf("TLSv1.2", "TLSv1.3"))).minExplicitVersion)
        assertNull(dexProto(24, call(null, listOf("runtime"))).minExplicitVersion)
    }

    @Test
    fun `platform default never gets an explicit version`() {
        val p = dexProto(24, call(null))
        assertNull(p.minExplicitVersion)
        assertTrue(p.platformRange != null)
    }

    @Test
    fun `no manifest minSdk - judged from the lowest known device level`() {
        assertEquals("SSLv3", dexProto(null, call("SSL")).minExplicitVersion)
    }

    @Test
    fun `DEX to TLS analyzer - TLSv1_1 context plus old enabled protocols, SSL and TLS, trust-all on the platform stack`() {
        val certs = "[Ljava/security/cert/X509Certificate;"
        val net = """
            .class public Lcom/bank/Net;
            .super Ljava/lang/Object;
            .method public static init()V
                .registers 4
                const-string v0, "TLSv1.1"
                invoke-static {v0}, Ljavax/net/ssl/SSLContext;->getInstance(Ljava/lang/String;)Ljavax/net/ssl/SSLContext;
                const-string v0, "SSL"
                invoke-static {v0}, Ljavax/net/ssl/SSLContext;->getInstance(Ljava/lang/String;)Ljavax/net/ssl/SSLContext;
                const-string v0, "TLS"
                invoke-static {v0}, Ljavax/net/ssl/SSLContext;->getInstance(Ljava/lang/String;)Ljavax/net/ssl/SSLContext;
                return-void
            .end method
        """
        val lax = """
            .class public Lcom/bank/Lax;
            .super Ljava/lang/Object;
            .implements Ljavax/net/ssl/X509TrustManager;
            .method public checkServerTrusted(${certs}Ljava/lang/String;)V
                .registers 3
                return-void
            .end method
        """
        val view = DexTestSupport.apk(mapOf("classes.dex" to DexBuilder.dex(net, lax)))
        val facts = DexTestSupport.runAll(view).getValue("classes.dex").facts
        assertEquals(1, facts.single().tlsCode.size)

        val r = run(manifests(model(minSdk = 24, nsc = null), null), facts).result.findings
        val byName = r.filterIsInstance<ProtocolConfigFound>().filter { it.analyzer == "dex" }.associateBy { it.sslContextName }
        assertEquals("TLSv1", byName.getValue("TLSv1.1").minExplicitVersion)
        assertEquals("SSLv3", byName.getValue("SSL").minExplicitVersion, "§5.3 wins: SSL at minSdk 24 enables SSLv3")
        assertEquals(listOf("SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2"), byName.getValue("SSL").versions)
        assertNull(byName.getValue("TLS").minExplicitVersion)
        assertTrue(byName.values.all { it.stack == "platform" })
        val code = r.filterIsInstance<CodeFinding>().single()
        assertEquals("TRUST_ALL", code.code)
        assertEquals("platform", code.stack)
    }
}
