package dev.cbomatic.engine.policy

import dev.cbomatic.api.ActionOwner
import dev.cbomatic.api.Asset
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.Severity
import dev.cbomatic.api.Usage
import dev.cbomatic.engine.policy.Fx.call
import dev.cbomatic.engine.policy.Fx.lib
import dev.cbomatic.engine.policy.Fx.named
import kotlin.test.Test
import kotlin.test.assertEquals

/** Effective action owner (A.4) and the hndlExposure severity raise (§7.1). */
class ActionOwnerTest {
    private fun hit(assets: List<Asset>,prefix: String, rule: String) = assets.named(prefix).ruleHits.single { it.ruleId == rule }

    @Test
    fun `occurrences only on the platform TLS stack - platform, severity stays LOW`() {
        val out = Fx.run(listOf(Fx.tls())).assets
        val h = hit(out, "proto:", "QV-TLS-KEX")
        assertEquals(ActionOwner.PLATFORM, h.actionOwner)
        assertEquals(Severity.LOW, h.severity, "hndlExposure=yes raises only for vendor-now / vendor-plan")
    }

    /** N02: a group list is set in code, so the platform default does not change it. */
    @Test
    fun `a classical group list on the platform stack is the vendor's, raised with hndlExposure`() {
        val h = Fx.run(listOf(Fx.tls(groups = listOf("secp384r1"))), pack = PackFixtures.pack).assets.single().ruleHits.single()
        assertEquals("QV-TLS-GROUPS", h.ruleId)
        assertEquals(ActionOwner.VENDOR_PLAN, h.actionOwner)
        assertEquals(Severity.MEDIUM, h.severity)
    }

    @Test
    fun `a classical group list in library code - library-owner`() {
        val list = Fx.tls(groups = listOf("secp384r1"), hint = OwnerHint.CodePackage("okhttp3.internal"), usage = Usage.CALLED)
        val h = Fx.run(listOf(list, lib("okhttp", "okhttp3", "4.12.0")), pack = PackFixtures.pack).assets.named("proto:").ruleHits.single()
        assertEquals("QV-TLS-GROUPS" to ActionOwner.LIBRARY_OWNER, h.ruleId to h.actionOwner)
    }

    @Test
    fun `occurrences only in a library - library-owner`() {
        val out = Fx.run(listOf(call("okhttp3.internal.X", "DES/CBC/PKCS5Padding"), lib("okhttp", "okhttp3", "4.12.0"))).assets
        assertEquals(ActionOwner.LIBRARY_OWNER, hit(out, "alg:des", "WEAK-DES").actionOwner)
    }

    @Test
    fun `app and library occurrences - the rule's own owner`() {
        val out = Fx.run(listOf(call("com.example.app.A", "DES/CBC/PKCS5Padding"), call("okhttp3.internal.X", "DES/CBC/PKCS5Padding"), lib("okhttp", "okhttp3"))).assets
        assertEquals(ActionOwner.VENDOR_NOW, hit(out, "alg:des", "WEAK-DES").actionOwner)
    }

    @Test
    fun `QV hit with hndlExposure yes in APP code is raised to MEDIUM`() {
        val out = Fx.run(listOf(call("com.example.app.E", "ECDH", api = "KeyAgreement.getInstance", params = mapOf("curve" to "secp256r1")))).assets
        val h = out.single().ruleHits.single { it.ruleId == "QV-ECDH" }
        assertEquals(ActionOwner.VENDOR_PLAN, h.actionOwner)
        assertEquals(Severity.MEDIUM, h.severity)
    }

    @Test
    fun `QV hit in a library is library-owner and not raised`() {
        val out = Fx.run(listOf(call("okhttp3.internal.E", "ECDH", api = "KeyAgreement.getInstance", params = mapOf("curve" to "secp256r1")), lib("okhttp", "okhttp3"))).assets
        val h = out.single().ruleHits.single { it.ruleId == "QV-ECDH" }
        assertEquals(ActionOwner.LIBRARY_OWNER, h.actionOwner)
        assertEquals(Severity.LOW, h.severity)
    }

    @Test
    fun `a trust-all finding on the platform stack stays vendor-now`() {
        val out = Fx.run(listOf(Fx.trustAll("com.example.app.Trust"))).assets
        val h = out.single().ruleHits.single { it.ruleId == "FIND-TRUST-ALL" }
        assertEquals(ActionOwner.VENDOR_NOW, h.actionOwner)
        assertEquals(Severity.CRITICAL, h.severity)
    }

    @Test
    fun `none stays none`() {
        val out = Fx.run(listOf(call("com.example.app.A", "AES/GCM/NoPadding", params = mapOf("keySize" to "256")))).assets
        assertEquals(ActionOwner.NONE, out.single().ruleHits.single().actionOwner)
    }
}
