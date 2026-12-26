package dev.cbomatic.api

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class StatusPrecedenceTest {
    @Test
    fun `status precedence is the 7_1 order`() {
        assertEquals(
            listOf(
                Status.WEAK_NOW, Status.ACTION_REQUIRED, Status.QUANTUM_VULNERABLE, Status.LEGACY,
                Status.UNKNOWN, Status.HYBRID, Status.PQC, Status.QUANTUM_RESISTANT,
            ),
            StatusPolicy.precedence,
        )
    }

    @Test
    fun `the most urgent status wins`() {
        assertEquals(Status.WEAK_NOW, StatusPolicy.mostUrgent(listOf(Status.QUANTUM_VULNERABLE, Status.WEAK_NOW, Status.LEGACY)))
        assertEquals(Status.ACTION_REQUIRED, StatusPolicy.mostUrgent(listOf(Status.QUANTUM_VULNERABLE, Status.ACTION_REQUIRED)))
        assertEquals(Status.HYBRID, StatusPolicy.mostUrgent(listOf(Status.PQC, Status.HYBRID, Status.QUANTUM_RESISTANT)))
        assertNull(StatusPolicy.mostUrgent(emptyList()))
    }

    @Test
    fun `quantum status follows the same relative order`() {
        assertEquals(QuantumStatus.QUANTUM_VULNERABLE, StatusPolicy.mostUrgentQuantum(listOf(QuantumStatus.PQC, QuantumStatus.QUANTUM_VULNERABLE)))
        assertEquals(QuantumStatus.UNKNOWN, StatusPolicy.mostUrgentQuantum(listOf(QuantumStatus.HYBRID, QuantumStatus.UNKNOWN)))
        val statusOrder = StatusPolicy.precedence.map { it.name }
        assertEquals(StatusPolicy.quantumPrecedence.map { it.name }, statusOrder.filter { n -> QuantumStatus.entries.any { it.name == n } })
    }

    @Test
    fun `severity order is most severe first`() {
        assertEquals(listOf(Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO), StatusPolicy.severityOrder)
    }

    @Test
    fun `inheritance steps are in evaluation order and pins follow certificates`() {
        assertEquals(
            listOf(AssetType.KEY, AssetType.KEY_TEMPLATE, AssetType.CERTIFICATE, AssetType.PIN, AssetType.PROTOCOL),
            StatusPolicy.inheritance.map { it.target },
        )
        assertEquals(InheritFrom.MATCHED_CA_CERTIFICATE, StatusPolicy.inheritance.single { it.target == AssetType.PIN }.from)
        assertEquals(InheritFrom.RULE_QV_TLS_KEX, StatusPolicy.inheritance.single { it.target == AssetType.PROTOCOL }.from)
        StatusPolicy.inheritance.forEach { assertEquals(Status.UNKNOWN, it.fallback) }
    }
}
