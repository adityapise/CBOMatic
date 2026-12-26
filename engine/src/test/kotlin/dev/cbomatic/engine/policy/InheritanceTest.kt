package dev.cbomatic.engine.policy

import dev.cbomatic.api.QuantumStatus
import dev.cbomatic.api.Status
import dev.cbomatic.engine.policy.Fx.named
import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Inheritance (§7.1, A.4 step 5): certificate ← its key algorithm; pin ← the resolved CA certificate or UNKNOWN. */
class InheritanceTest {
    @Test
    fun `a certificate with an RSA-1024 key inherits WEAK_NOW from its key algorithm`() {
        val der = Fx.certificate(Fx.rsaKeySpki(1024), cn = "Leaf", issuerCn = "Issuer")
        val out = Fx.run(listOf(Fx.cert(der))).assets
        val cert = out.named("cert:")
        assertEquals(Status.WEAK_NOW, cert.status)
        assertEquals(QuantumStatus.QUANTUM_VULNERABLE, cert.quantumStatus)
        val from = assertNotNull(cert.statusInheritedFrom)
        assertTrue(from.startsWith("alg:rsa-1024"), from)
        assertTrue(cert.ruleHits.isEmpty())
    }

    @Test
    fun `a certificate with an RSA-4096 key inherits QUANTUM_VULNERABLE`() {
        val der = Fx.certificate(Fx.rsaKeySpki(4096), cn = "Leaf", issuerCn = "Issuer")
        val cert = Fx.run(listOf(Fx.cert(der))).assets.named("cert:")
        assertEquals(Status.QUANTUM_VULNERABLE, cert.status)
    }

    @Test
    fun `a resolved pin inherits from the CA certificate, which inherits from its key`() {
        val pin = Fx.pin("r/mIkG3eEpVdm+u/ko/cwxzOMo1bk4TyHIlByibiA5E=", Fx.caKey(curve = null, alg = "RSA", size = 4096))
        val out = Fx.run(listOf(pin)).assets
        val cert = out.named("cert:")
        val p = out.named("pin:")
        assertEquals(Status.QUANTUM_VULNERABLE, cert.status)
        assertEquals(Status.QUANTUM_VULNERABLE, p.status)
        assertEquals(QuantumStatus.QUANTUM_VULNERABLE, p.quantumStatus)
        assertEquals(cert.bomRef, p.statusInheritedFrom)
    }

    @Test
    fun `an unresolved pin is UNKNOWN`() {
        val p = Fx.run(listOf(Fx.pin("r/mIkG3eEpVdm+u/ko/cwxzOMo1bk4TyHIlByibiA5E=", null))).assets.named("pin:")
        assertEquals(Status.UNKNOWN, p.status)
        assertEquals(QuantumStatus.UNKNOWN, p.quantumStatus)
        assertNull(p.statusInheritedFrom)
    }

    @Test
    fun `an own hit with higher precedence wins over the inherited status`() {
        val der = Fx.certificate(Fx.rsaKeySpki(4096), cn = "Old", issuerCn = "Issuer", notAfter = Instant.parse("2025-01-01T00:00:00Z"))
        val cert = Fx.run(listOf(Fx.cert(der))).assets.named("cert:")
        assertEquals(Status.ACTION_REQUIRED, cert.status, "CERT-EXPIRED beats the inherited QUANTUM_VULNERABLE")
        assertEquals(QuantumStatus.QUANTUM_VULNERABLE, cert.quantumStatus)
    }
}
