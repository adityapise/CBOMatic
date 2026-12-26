package dev.cbomatic.engine.policy

import dev.cbomatic.api.CbomaticInternalException
import dev.cbomatic.api.CodeMeanings
import dev.cbomatic.api.PackRef
import dev.cbomatic.engine.config.EngineDefaults
import dev.cbomatic.engine.config.SafeYaml
import dev.cbomatic.engine.config.YamlRuleException
import dev.cbomatic.engine.config.YamlValue
import dev.cbomatic.engine.knowledge.PinDbHeader
import java.time.LocalDate
import java.time.temporal.ChronoUnit

/** The `policy:` section of `defaults.yaml` (P16a): CBM-W005 pin-db age and the Cronet note's Chromium version. */
public data class PolicyDefaults(val pinDbMaxAgeDays: Int, val cronetPqDefaultFromChromium: Int) {
    public companion object {
        private const val SECTION = "policy"
        private const val AGE = "pin-db-max-age-days"
        private const val CRONET = "cronet-pq-default-from-chromium"

        /** From the bundled `defaults.yaml`; a broken bundled file is `CBM-E000`. */
        public fun bundled(): PolicyDefaults {
            val bytes = PolicyDefaults::class.java.getResourceAsStream(EngineDefaults.RESOURCE)?.use { it.readBytes() }
                ?: throw CbomaticInternalException(E000, "defaults.yaml missing")
            return fromYaml(bytes)
        }

        public fun fromYaml(bytes: ByteArray): PolicyDefaults {
            val root = try {
                SafeYaml.load(bytes, "defaults.yaml")
            } catch (e: YamlRuleException) {
                throw CbomaticInternalException(E000, "defaults.yaml ${e.message}")
            }
            val m = ((root as? YamlValue.Map)?.entries?.get(SECTION) as? YamlValue.Map) ?: bad("missing section")
            (m.entries.keys - setOf(AGE, CRONET)).firstOrNull()?.let { bad("unknown key $it") }
            fun int(k: String) = ((m.entries[k] as? YamlValue.Scalar)?.text?.toIntOrNull()?.takeIf { it > 0 }) ?: bad("bad value $k")
            return PolicyDefaults(int(AGE), int(CRONET))
        }

        private fun bad(why: String): Nothing = throw CbomaticInternalException(E000, "defaults.yaml $.$SECTION: $why")
        private const val E000 = "CBM-E000"
    }
}

/**
 * `CBM-W005` (§7.4, A.3): the pin-db snapshot is older than `pin-db-max-age-days`, or the rule pack is past its
 * `reviewBy`, both measured at the `--as-of` date, never the wall clock. [pinDbDate] is null when no pin-db ships
 * (emergency cut E-1): then only the pack is checked.
 */
public object Freshness {
    public const val CODE: String = "CBM-W005"

    /** The pin-db snapshot date for [PipelineInput.pinDbDate], from the bundled pin-db header (P11b); null when none ships. */
    public fun pinDbDate(header: PinDbHeader? = PinDbHeader.fromClasspath()): LocalDate? = header?.snapshotDate

    public fun warnings(asOf: LocalDate, pinDbDate: LocalDate?, pack: PackRef, maxPinDbAgeDays: Int): List<String> = buildList {
        if (pinDbDate != null && ChronoUnit.DAYS.between(pinDbDate, asOf) > maxPinDbAgeDays) {
            add(CodeMeanings.line(CODE, "Pin-db snapshot $pinDbDate is older than $maxPinDbAgeDays days at $asOf"))
        }
        if (asOf.isAfter(pack.reviewBy)) add(CodeMeanings.line(CODE, "Rule pack ${pack.id} ${pack.version} is past its review date ${pack.reviewBy}"))
    }
}
