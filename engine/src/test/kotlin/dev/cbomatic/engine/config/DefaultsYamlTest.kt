package dev.cbomatic.engine.config

import dev.cbomatic.api.CbomaticInternalException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class DefaultsYamlTest {
    private val s = EngineDefaults.bundled().settings()

    @Test
    fun `bundled limits are the 4_7 defaults`() {
        val l = s.limits
        assertEquals(4L shl 30, l.maxInflatedBytes)
        assertEquals(512L shl 20, l.maxEntryBytes)
        assertEquals(64L shl 20, l.maxDexBytes)
        assertEquals(200, l.maxCompressionRatio)
        assertEquals(300_000, l.maxEntries)
        assertEquals(3, l.maxDepth)
        assertEquals(2_000_000L, l.maxPbMessages)
        assertEquals(1_000_000L, l.maxPoolStrings)
        assertEquals(1_000_000L, l.maxEqualStringPairs)
        assertEquals(1_000_000L, l.maxTableEntries)
        assertEquals(65_536, l.maxCertBytes)
        assertEquals(64, l.maxCertExtensions)
        assertEquals(16_384, l.maxRsaModulusBits)
        assertEquals(1L shl 32, l.maxRsaPublicExponent)
    }

    @Test
    fun `bundled budgets and object limits are the A_5 defaults`() {
        val b = s.budgets
        assertEquals(200_000_000L, b.dexInstructionsPerUnit)
        assertEquals(2_000_000L, b.constStepsPerMethod)
        assertEquals(64, b.fixpointPassesPerMethod)
        assertEquals(20_000L, b.asn1NodesPerObject)
        assertEquals(5_000_000L, b.asn1NodesPerUnit)
        assertEquals(2_000_000L, b.pbMessagesPerFile)
        assertEquals(128L shl 20, b.materialBytesPerEntry)
        assertEquals(100_000, b.findingsPerScan)
        assertEquals(1_000_000L, b.stringsPerPool)
        assertEquals(256L shl 20, b.elfLoadBytesPerElf)
        assertEquals(10_000, b.trustManagerInstructionsPerMethod)
        assertEquals(1L shl 30, b.spoolBytesTotal)
        assertEquals(8, b.unitMemoryFactor)
        val t = EngineDefaults.bundled().settings().thresholds
        assertEquals(4.0 to 16, t.stringHighEntropyBits to t.stringStatsMinLength)
        val o = s.objectLimits
        assertEquals(listOf(200_000, 1_000, 50_000, 10_000, 1_000, 1_000, 10_000),
            listOf(o.rawFindingsPerUnit, o.occurrencesPerAsset, o.assetsPerInventory, o.componentsPerInventory,
                o.certificatesPerEntry, o.nestedArchivesTotal, o.diagnosticsTotal))
        assertEquals(emptyList(), s.nonDefaultOptions)
    }

    private val bundledText = EngineDefaults::class.java.getResourceAsStream(EngineDefaults.RESOURCE)!!.use { String(it.readBytes()) }

    private fun broken(text: String): String = assertFailsWith<CbomaticInternalException> { EngineDefaults.fromYaml(text.toByteArray()) }
        .also { assertEquals("CBM-E000", it.code) }.message!!

    @Test
    fun `a missing key, an unknown key or a bad value in defaults yaml is CBM-E000`() {
        assertTrue(broken(bundledText.replace("  max-dex: 64m\n", "")).contains("limits.max-dex"))
        assertTrue(broken(bundledText.replace("  max-dex: 64m\n", "  max-dex: 64m\n  max-foo: 1\n")).contains("max-foo"))
        assertTrue(broken(bundledText.replace("max-dex: 64m", "max-dex: 64x")).contains("max-dex"))
        assertTrue(broken(bundledText.replace("max-depth: 3", "max-depth: 0")).contains("max-depth"))
        assertTrue(broken(bundledText.replace("objectLimits:", "objectLimitz:")).contains("objectLimits"))
        assertTrue(broken(bundledText.replace("string-high-entropy-bits: 4.0", "string-high-entropy-bits: high")).contains("string-high-entropy-bits"))
        assertTrue(broken(bundledText.replace("  string-stats-min-length: 16\n", "")).contains("string-stats-min-length"))
    }

    @Test
    fun `defaults yaml goes through the safe loader rules`() {
        broken(bundledText.replace("max-entries: 300000", "max-entries: &n 300000\n  max-depth-x: *n"))
        broken(bundledText.replace("  max-dex: 64m\n", "  max-dex: 64m\n  max-dex: 65m\n"))
        broken(bundledText.replace("max-dex: 64m", "max-dex: !!binary aGk="))
    }

    @Test
    fun `safe yaml rejects aliases, custom tags, duplicates and big files and keeps scalars as text`() {
        fun rule(t: String) = assertFailsWith<YamlRuleException> { SafeYaml.load(t.toByteArray(), "t") }.message!!
        assertTrue(rule("a: &x 1\nb: *x\n").contains("anchors"))
        assertTrue(rule("a: &x [1]\nb: *x\n").contains("anchors"))
        assertTrue(rule("a: !foo 1\n").contains("tag"))
        assertTrue(rule("a: 1\na: 2\n").contains("duplicate"))
        assertTrue(rule("a: [\n").contains("not valid YAML"))
        val big = ("#" + "x".repeat(1023) + "\n").repeat(5 * 1024 + 1)
        assertTrue(rule(big).contains("5 MiB"))
        val v = SafeYaml.load("a: 7\nb: [x, 2]\n".toByteArray(), "t") as YamlValue.Map
        assertEquals(YamlValue.Scalar("7", "int"), v.entries["a"])
        assertEquals(YamlValue.Seq(listOf(YamlValue.Scalar("x", "str"), YamlValue.Scalar("2", "int"))), v.entries["b"])
    }
}
