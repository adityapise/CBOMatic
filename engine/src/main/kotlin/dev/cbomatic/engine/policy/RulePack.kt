package dev.cbomatic.engine.policy

import dev.cbomatic.api.ActionOwner
import dev.cbomatic.api.PackRef
import dev.cbomatic.api.QuantumStatus
import dev.cbomatic.api.Severity
import dev.cbomatic.api.Status
import java.time.LocalDate
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** A rule pack file (A.4 schema). Decoded strictly: unknown fields are `CBM-E011`. */
@Serializable
public data class RulePack(
    val schemaVersion: Int,
    val pack: PackHeader,
    val params: Map<String, JsonPrimitive> = emptyMap(),
    val rules: List<Rule>,
)

/** `pack:`: id, version and ISO dates (`date`, `reviewBy`). */
@Serializable
public data class PackHeader(val id: String, val version: String, val date: String, val reviewBy: String)

/** What a rule applies to (A.4 `kind`). */
@Serializable
public enum class RuleKind {
    @SerialName("asset") ASSET,
    @SerialName("componentNote") COMPONENT_NOTE,
    @SerialName("annotation") ANNOTATION,
}

/** How binding a rule's source is (§7.2 `status_of_source`). */
@Serializable
public enum class SourceStatus {
    @SerialName("binding") BINDING,
    @SerialName("contractual") CONTRACTUAL,
    @SerialName("proposed") PROPOSED,
    @SerialName("guidance") GUIDANCE,
    @SerialName("reference") REFERENCE,
}

/**
 * One rule (A.4). [match], `severityWhen[].if` and [annotates] are match-language maps kept as JSON and checked at load
 * time. [source] is a string or a list of strings. [title] is the default message (A.4 "default = rule title").
 */
@Serializable
public data class Rule(
    val id: String,
    val kind: RuleKind = RuleKind.ASSET,
    val enabled: Boolean = true,
    val title: String? = null,
    val match: JsonObject? = null,
    val status: Status? = null,
    val quantumStatus: QuantumStatus? = null,
    val severity: Severity? = null,
    val severityWhen: List<SeverityWhen> = emptyList(),
    val hndlRaise: Boolean = false,
    val suppressedBy: List<String> = emptyList(),
    /** An [dev.cbomatic.engine.merge.RsaProof] name: the rule hits only if some place of the asset has it. */
    val proof: String? = null,
    val actionOwner: ActionOwner? = null,
    val message: String? = null,
    val whatToDo: String? = null,
    val cwe: List<String> = emptyList(),
    val masvs: List<String> = emptyList(),
    val source: JsonElement? = null,
    @SerialName("status_of_source") val statusOfSource: SourceStatus? = null,
    val deadline: Deadline? = null,
    val effective: String? = null,
    val annotates: JsonObject? = null,
) {
    /** [source] as a list. */
    val sources: List<String>
        get() = when (val s = source) {
            null -> emptyList()
            is JsonPrimitive -> listOf(s.content)
            is JsonArray -> s.mapNotNull { (it as? JsonPrimitive)?.content }
            else -> emptyList()
        }

    /** The quantum status this rule sets: explicit, else the same as a QV/QR/PQC/HYBRID [status] (A.4 default). */
    val quantum: QuantumStatus?
        get() = quantumStatus ?: when (status) {
            Status.QUANTUM_VULNERABLE -> QuantumStatus.QUANTUM_VULNERABLE
            Status.QUANTUM_RESISTANT -> QuantumStatus.QUANTUM_RESISTANT
            Status.PQC -> QuantumStatus.PQC
            Status.HYBRID -> QuantumStatus.HYBRID
            else -> null
        }

    /** The `effective` date, if any (validated at load time). */
    val effectiveDate: LocalDate? get() = effective?.let { LocalDate.parse(it) }
}

/** `severityWhen` entry: the first entry whose `if` matches sets the severity. */
@Serializable
public data class SeverityWhen(@SerialName("if") val condition: JsonObject, val then: Severity)

/** Optional dated deadlines of a rule (years; "after 2030" = from 2031-01-01, §7.2). */
@Serializable
public data class Deadline(
    @SerialName("deprecated_after") val deprecatedAfter: Int? = null,
    @SerialName("disallowed_after") val disallowedAfter: Int? = null,
    val jurisdiction: String? = null,
)

/** A loaded, checked pack: the rules, its [ref] for every output, and `CBM-W009` for a custom pack. */
public data class LoadedPack(val pack: RulePack, val ref: PackRef, val warnings: List<String>) {
    public val enabledRules: List<Rule> get() = pack.rules.filter { it.enabled }
}
