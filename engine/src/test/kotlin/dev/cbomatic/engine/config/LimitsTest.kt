package dev.cbomatic.engine.config

import dev.cbomatic.api.RunInfo
import dev.cbomatic.engine.runner.UsageException
import java.time.LocalDate
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class LimitsTest {
    private val d = EngineDefaults.bundled()

    @Test
    fun `every non-default limit, budget and object limit is listed, sorted and canonical`() {
        val s = d.settings(
            mapOf(
                "max-dex" to "128m", "max-ratio" to "300:1", "max-entries" to "400000", "max-inflated" to "8192M",
                "budget.findings-per-scan" to "50000", "budget.spool-bytes-total" to "2147483648", "object.diagnostics-total" to "500",
            ),
        )
        assertEquals(
            listOf(
                "budget.findings-per-scan=50000", "budget.spool-bytes-total=2g", "max-dex=128m", "max-entries=400000",
                "max-inflated=8g", "max-ratio=300", "object.diagnostics-total=500",
            ),
            s.nonDefaultOptions,
        )
        assertEquals(128L shl 20, s.limits.maxDexBytes)
        assertEquals(300, s.limits.maxCompressionRatio)
        assertEquals(50_000, s.budgets.findingsPerScan)
        assertEquals(500, s.objectLimits.diagnosticsTotal)
    }

    @Test
    fun `every setting can be changed and then appears in RunInfo nonDefaultOptions`() {
        for (key in EngineDefaults.KEYS.filterNot { it.fixed }) {
            val doubled = d[key] * 2
            val s = d.settings(mapOf(key.optionName to doubled.toString()))
            val expected = "${key.optionName}=${EngineDefaults.format(key.kind, doubled)}"
            val run = RunInfo(LocalDate.of(2027, 4, 16), sortedMapOf(), s.nonDefaultOptions, null, true, true, 0, emptyList(), emptyList())
            assertEquals(listOf(expected), run.nonDefaultOptions, key.optionName)
        }
    }

    @Test
    fun `a value equal to the default is not listed`() {
        assertEquals(emptyList(), d.settings(mapOf("max-dex" to "67108864", "max-ratio" to "200:1")).nonDefaultOptions)
    }

    @Test
    fun `protobuf and string-pool budgets follow their limits`() {
        val s = d.settings(mapOf("max-pb-messages" to "10", "max-pool-strings" to "20"))
        assertEquals(10L, s.budgets.pbMessagesPerFile)
        assertEquals(20L, s.budgets.stringsPerPool)
    }

    @Test
    fun `bad, unknown, fixed and overflowing values are CBM-E012`() {
        for ((k, v) in listOf(
            "max-dex" to "64x", "max-dex" to "0", "max-dex" to "-1", "max-ratio" to "200:2", "max-entries" to "1e6",
            "max-depth" to "99999999999", "max-inflated" to "99999999999g", "max-foo" to "1",
            "max-cert-bytes" to "128k", "max-rsa-modulus-bits" to "8192",
        )) {
            val e = assertFailsWith<UsageException>("$k=$v") { d.settings(mapOf(k to v)) }
            assertEquals("CBM-E012", e.code)
        }
    }
}
