package dev.cbomatic.analyzers.tls

import dev.cbomatic.analyzers.tls.TlsTestSupport.el
import dev.cbomatic.analyzers.tls.TlsTestSupport.manifests
import dev.cbomatic.analyzers.tls.TlsTestSupport.model
import dev.cbomatic.analyzers.tls.TlsTestSupport.nsc
import dev.cbomatic.analyzers.tls.TlsTestSupport.run
import dev.cbomatic.analyzers.tls.TlsTestSupport.table
import dev.cbomatic.api.InputFact
import dev.cbomatic.api.ProtocolConfigFound
import dev.cbomatic.fixtures.android.FakeContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** A.19 defaults by SDK level (M0-10 F7/F13), read from the bundled `defaults.yaml`. */
class NscDefaultsTest {
    private val defaults = PlatformDefaults(FakeContext.BUNDLED_THRESHOLDS.nsc)

    private fun noNsc(minSdk: Int, targetSdk: Int, usesCleartext: Boolean? = null) =
        run(manifests(model(minSdk = minSdk, targetSdk = targetSdk, usesCleartext = usesCleartext, nsc = null), null)).result.findings

    @Test
    fun `no NSC - targetSdk 27 permits cleartext, targetSdk 28 does not (A_19 table)`() {
        val t27 = noNsc(24, 27).filterIsInstance<ProtocolConfigFound>().single()
        val t28 = noNsc(28, 28).filterIsInstance<ProtocolConfigFound>().single()
        assertEquals(true, t27.cleartextPermitted)
        assertEquals(false, t28.cleartextPermitted)
        assertEquals("application", t27.loc.symbol)
        assertTrue(listOf(t27, t28).all { it.stack == "platform" && it.appliesToStack == "platform" && it.versions == null })
    }

    @Test
    fun `targetSdk 28+ with minSdk 27 or lower - INFO cleartext permitted on older devices`() {
        val f = noNsc(24, 34)
        assertEquals(false, f.filterIsInstance<ProtocolConfigFound>().single().cleartextPermitted)
        val info = f.filterIsInstance<InputFact>().single()
        assertEquals(NscFindings.CLEARTEXT_DEFAULT_OLD_DEVICES, info.code)
        assertEquals("cleartext permitted by default on API 24–27 devices", info.detail)
        assertTrue(noNsc(28, 34).none { it is InputFact })
    }

    @Test
    fun `explicit usesCleartextTraffic decides without NSC, is ignored with an NSC and from targetSdk 38`() {
        assertEquals(CleartextDefault(true, null), defaults.cleartext(24, 34, true, nscPresent = false))
        assertEquals(CleartextDefault(false, 24..27), defaults.cleartext(24, 34, true, nscPresent = true))
        assertEquals(CleartextDefault(false, 24..27), defaults.cleartext(24, 38, true, nscPresent = false))
        assertEquals(CleartextDefault(false, null), defaults.cleartext(24, 27, false, nscPresent = false))
        // An NSC base-config without the attribute takes the SDK default.
        val r = run(manifests(model(minSdk = 24, targetSdk = 34, usesCleartext = true), table("" to nsc(el("base-config"))))).result
        assertEquals(false, r.findings.filterIsInstance<ProtocolConfigFound>().single().cleartextPermitted)
        assertEquals(1, r.findings.count { it is InputFact && it.code == NscFindings.CLEARTEXT_DEFAULT_OLD_DEVICES })
    }

    @Test
    fun `no INTERNET permission and no NSC - no protocol finding`() {
        val r = run(manifests(model(nsc = null, permissions = emptyList()), null)).result
        assertTrue(r.findings.none { it is ProtocolConfigFound || it is InputFact })
    }

    @Test
    fun `user CAs trusted by default only below targetSdk 24`() {
        assertTrue(defaults.userCaTrustedByDefault(23))
        assertTrue(!defaults.userCaTrustedByDefault(24))
    }

    @Test
    fun `platform range text - both ends, joined ranges, Conscrypt note, lower bound unknown`() {
        assertEquals(
            "Android API 24–36: TLS 1.0–1.2 on API 24–28, 1.0–1.3 on API 29–34, 1.2–1.3 on API 35+; " +
                "on API 29–34 the minimum can be 1.2 with an updated Conscrypt module",
            defaults.platformRange(24, 36),
        )
        assertEquals("Android API 35–36: TLS 1.2–1.3 on API 35+", defaults.platformRange(35, 36))
        assertEquals(
            "Android API 30–34: TLS 1.0–1.3 on API 30–34, 1.2–1.3 on API 35+; on API 30–34 the minimum can be 1.2 with an updated Conscrypt module",
            defaults.platformRange(30, 34),
        )
        assertTrue(defaults.platformRange(21, 34).endsWith("; API 21–23: lower bound unknown"))
        assertTrue(defaults.platformRange(null, null).contains("minSdk unknown: lower bound unknown"))
        assertNull(noNsc(24, 34).filterIsInstance<ProtocolConfigFound>().single().sslContextName)
        assertEquals(defaults.platformRange(24, 34), noNsc(24, 34).filterIsInstance<ProtocolConfigFound>().single().platformRange)
    }
}
