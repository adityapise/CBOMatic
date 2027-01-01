package dev.cbomatic.api

/** What an asset type inherits its status from when no rule sets one (§7.1). */
public enum class InheritFrom { PUBLIC_KEY_ALGORITHM, ALGORITHM, MATCHED_CA_CERTIFICATE, RULE_QV_TLS_KEX }

/** One status inheritance step: [target] takes its status from [from], else [fallback]. */
public data class InheritanceRule(val target: AssetType, val from: InheritFrom, val fallback: Status)

/** Status precedence and inheritance, defined once as data (§7.1); the policy engine (P16a) uses these. */
public object StatusPolicy {
    /** Most urgent first: WEAK_NOW > ACTION_REQUIRED > QUANTUM_VULNERABLE > LEGACY > UNKNOWN > HYBRID > PQC > QUANTUM_RESISTANT. */
    public val precedence: List<Status> = Status.entries.toList()

    /** Quantum status precedence, in the same relative order as [precedence] (P02). */
    public val quantumPrecedence: List<QuantumStatus> = listOf(
        QuantumStatus.QUANTUM_VULNERABLE, QuantumStatus.UNKNOWN, QuantumStatus.HYBRID, QuantumStatus.PQC, QuantumStatus.QUANTUM_RESISTANT,
    )

    /** Severity order, most severe first. */
    public val severityOrder: List<Severity> = Severity.entries.toList()

    /**
     * Inheritance steps in evaluation order: algorithms are classified first, so keys, templates and certificates can
     * inherit; pins follow certificates; protocols take QV-TLS-KEX or QV-TLS-GROUPS. Any other algorithm without a status gets
     * UNKNOWN and the INFO hit UNKNOWN-ALG.
     */
    public val inheritance: List<InheritanceRule> = listOf(
        InheritanceRule(AssetType.KEY, InheritFrom.ALGORITHM, Status.UNKNOWN),
        InheritanceRule(AssetType.KEY_TEMPLATE, InheritFrom.ALGORITHM, Status.UNKNOWN),
        InheritanceRule(AssetType.CERTIFICATE, InheritFrom.PUBLIC_KEY_ALGORITHM, Status.UNKNOWN),
        InheritanceRule(AssetType.PIN, InheritFrom.MATCHED_CA_CERTIFICATE, Status.UNKNOWN),
        InheritanceRule(AssetType.PROTOCOL, InheritFrom.RULE_QV_TLS_KEX, Status.UNKNOWN),
    )

    /** Rule ID of the INFO hit for an algorithm that no rule classified. */
    public const val UNKNOWN_ALG_RULE: String = "UNKNOWN-ALG"

    /** The most urgent status, or null for no statuses. */
    public fun mostUrgent(statuses: Collection<Status>): Status? = statuses.minByOrNull { it.ordinal }

    /** The most urgent quantum status, or null for none. */
    public fun mostUrgentQuantum(statuses: Collection<QuantumStatus>): QuantumStatus? =
        statuses.minByOrNull { quantumPrecedence.indexOf(it) }
}
