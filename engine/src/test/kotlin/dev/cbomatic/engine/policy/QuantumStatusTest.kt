package dev.cbomatic.engine.policy

import dev.cbomatic.api.AlgorithmProps
import dev.cbomatic.api.QuantumStatus
import dev.cbomatic.api.Status
import dev.cbomatic.engine.policy.Fx.call
import dev.cbomatic.engine.policy.Fx.hitIds
import dev.cbomatic.engine.policy.Fx.named
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Status precedence and the separate quantum status (§7.1, A.4 step 4). */
class QuantumStatusTest {
    @Test
    fun `QV-RSA and WEAK-RSA-LT2048 give WEAK_NOW, quantum status from QV-RSA, both hits listed`() {
        val a = Fx.run(listOf(call("com.example.app.K", "RSA/ECB/PKCS1Padding", params = mapOf("keySize" to "1024")))).assets.single()
        assertEquals(Status.WEAK_NOW, a.status)
        assertEquals(QuantumStatus.QUANTUM_VULNERABLE, a.quantumStatus)
        assertEquals(setOf("QV-RSA", "WEAK-RSA-LT2048"), a.hitIds().toSet())
        assertNull(a.statusInheritedFrom)
    }

    @Test
    fun `a large RSA key is only quantum vulnerable`() {
        val a = Fx.run(listOf(call("com.example.app.K", "RSA/ECB/PKCS1Padding", params = mapOf("keySize" to "4096")))).assets.single()
        assertEquals(Status.QUANTUM_VULNERABLE, a.status)
        assertEquals(QuantumStatus.QUANTUM_VULNERABLE, a.quantumStatus)
    }

    @Test
    fun `AES-256-GCM is quantum resistant`() {
        val a = Fx.run(listOf(call("com.example.app.A", "AES/GCM/NoPadding", params = mapOf("keySize" to "256")))).assets.single()
        assertEquals(Status.QUANTUM_RESISTANT, a.status)
        assertEquals(QuantumStatus.QUANTUM_RESISTANT, a.quantumStatus)
    }

    @Test
    fun `AES with unknown key size is quantum resistant in the default pack, with or without a mode, the key size stays unknown`() {
        for ((raw, api) in listOf("AES" to "KeyGenerator.getInstance", "AES/CBC/PKCS5Padding" to "Cipher.getInstance", "AES/GCM/NoPadding" to "Cipher.getInstance")) {
            val a = Fx.run(listOf(call("com.example.app.A", raw, api = api)), pack = RuleYamlLoader.bundled()).assets.single()
            assertEquals(QuantumStatus.QUANTUM_RESISTANT, a.quantumStatus, raw)
            assertTrue("SYM-OK" in a.hitIds(), "$raw: ${a.hitIds()}")
            assertNull((a.props as AlgorithmProps).keySize, raw)
        }
    }

    @Test
    fun `AES-ECB is WEAK_NOW but keeps no quantum hit - quantum status UNKNOWN`() {
        val a = Fx.run(listOf(call("com.example.app.A", "AES/ECB/PKCS5Padding", params = mapOf("keySize" to "128")))).assets.single()
        assertEquals(Status.WEAK_NOW, a.status)
        assertEquals(QuantumStatus.UNKNOWN, a.quantumStatus, "the WEAK rule sets no quantum status and SYM-OK excludes ECB")
    }

    @Test
    fun `a TLS configuration offering the hybrid group is HYBRID`() {
        val out = Fx.run(listOf(Fx.tls(stack = "okhttp", versions = listOf("TLSv1.3"), groups = listOf("X25519MLKEM768", "x25519")))).assets
        val p = out.named("proto:")
        assertEquals(Status.HYBRID, p.status)
        assertEquals(QuantumStatus.HYBRID, p.quantumStatus)
    }

    @Test
    fun `an unclassified algorithm is UNKNOWN with the UNKNOWN-ALG hit`() {
        val a = Fx.run(listOf(call("com.example.app.X", "Frobnicate/XYZ/NoPadding"))).assets.single()
        assertEquals(Status.UNKNOWN, a.status)
        assertEquals(QuantumStatus.UNKNOWN, a.quantumStatus)
        assertEquals(listOf("UNKNOWN-ALG"), a.hitIds())
        assertEquals("Algorithm not classified.", a.ruleHits.single().message)
    }
}
