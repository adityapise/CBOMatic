package dev.cbomatic.engine.policy

import dev.cbomatic.api.AlgorithmProps
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.Location
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.ProtocolConfigFound
import dev.cbomatic.api.ProtocolProps
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.Status
import dev.cbomatic.api.Usage
import dev.cbomatic.engine.policy.Fx.call
import dev.cbomatic.engine.policy.Fx.hitIds
import dev.cbomatic.engine.policy.Fx.named
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** FIX06: rule precision from the TRI01 verdicts, through the whole pipeline with the bundled default pack. */
class Tri01PolicyTest {
    private val pack = RuleYamlLoader.bundled()

    private fun run(vararg f: RawFinding) = Fx.run(f.toList(), pack = pack).assets

    @Test
    fun `TRI01-3 - a standalone GCM spec is a GCM mode asset without UNKNOWN-ALG, AES-GCM next to an AES name`() {
        val alone = run(call("com.example.app.Push", "GCM", api = "GCMParameterSpec", params = mapOf("tagLen" to "128"))).single()
        val p = alone.props as AlgorithmProps
        assertEquals(listOf("UNKNOWN", "ae", "gcm", "128"), listOf(p.base, p.primitive, p.mode, p.tagLengthBits.toString()))
        assertEquals(Status.UNKNOWN, alone.status)
        assertFalse("UNKNOWN-ALG" in alone.hitIds())
        val aes = run(call("com.example.app.Push", "GCM", api = "GCMParameterSpec", params = mapOf("tagLen" to "128", "cipher" to "AES"))).single()
        assertEquals("AES-GCM", aes.name)
        assertEquals(listOf("SYM-OK"), aes.hitIds())
    }

    @Test
    fun `TRI01-4 - no WEAK-RSA-RAW when every occurrence is in Conscrypt CryptoUpcalls, the RSA asset and its other hits stay`() {
        val upcall = call("org.conscrypt.CryptoUpcalls", "RSA/ECB/NoPadding")
        val conscryptOnly = run(upcall).named("alg:rsa")
        assertEquals(listOf("QV-RSA"), conscryptOnly.hitIds())
        val alsoApp = run(upcall, call("com.example.app.Raw", "RSA/ECB/NoPadding")).named("alg:rsa")
        assertTrue("CHECK-RSA-RAW" in alsoApp.hitIds(), "an app occurrence keeps the rule")
        assertEquals(listOf("Lcom/example/app/Raw;"), alsoApp.ruleHits.single { it.ruleId == "CHECK-RSA-RAW" }.places.map { it.loc.symbol!!.substringBefore("->") })
        val text = mapOf("functions" to "encrypt", "textInput" to "true")
        val weak = run(call("org.conscrypt.CryptoUpcalls", "RSA/ECB/NoPadding", params = text), call("com.example.app.Raw", "RSA/ECB/NoPadding", params = text))
        assertTrue("WEAK-RSA-RAW" in weak.named("alg:rsa").hitIds())
        assertEquals(listOf("QV-RSA"), run(call("org.conscrypt.CryptoUpcalls", "RSA/ECB/NoPadding", params = text)).named("alg:rsa").hitIds())
    }

    private fun nsc(cleartext: Boolean, onionOnly: Boolean, element: String) = ProtocolConfigFound(
        Location("res/xml/nsc.xml", element, null), OwnerHint.Config("manifest"), Usage.CONFIG, Confidence.HIGH, "tls", null, null, null, null, "platform", cleartext, null,
        if (onionOnly) listOf("**.onion") else emptyList(), cleartextOnionOnly = onionOnly,
    )

    @Test
    fun `TRI01-5 - NSC-CLEARTEXT skips cleartext that only onion domain-configs permit, the cleartextPermitted fact stays`() {
        val onion = run(nsc(false, false, "base-config"), nsc(true, true, "domain-config[1]")).single()
        val props = onion.props as ProtocolProps
        assertEquals(true to true, props.cleartextPermitted to props.cleartextOnionOnly)
        assertFalse("NSC-CLEARTEXT" in onion.hitIds())
        val open = run(nsc(true, false, "base-config"), nsc(true, true, "domain-config[1]")).single()
        assertEquals(false, (open.props as ProtocolProps).cleartextOnionOnly)
        assertTrue("NSC-CLEARTEXT" in open.hitIds())
    }
}
