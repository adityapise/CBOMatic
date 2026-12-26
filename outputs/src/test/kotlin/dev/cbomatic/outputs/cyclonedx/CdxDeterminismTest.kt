package dev.cbomatic.outputs.cyclonedx

import dev.cbomatic.api.Hashing
import dev.cbomatic.api.Inventory
import dev.cbomatic.outputs.Fx
import dev.cbomatic.outputs.cyclonedx.CdxTest.str
import java.time.Instant
import java.time.LocalDate
import java.util.Locale
import java.util.TimeZone
import java.util.UUID
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class CdxDeterminismTest {
    private fun repro(inv: Inventory = Fx.inventory()): ByteArray = CycloneDxWriter.write(Fx.ctx(inv)) { UUID.randomUUID() }

    private fun serial(inv: Inventory): String = CdxTest.doc(Fx.ctx(inv)).str("serialNumber")

    private fun withOptions(vararg kv: Pair<String, String>): Inventory =
        Fx.inventory().let { it.copy(runInfo = it.runInfo.copy(effectiveOptions = sortedMapOf(*kv))) }

    @Test
    fun `reproducible - two runs give identical bytes, also under another locale and time zone`() {
        val a = repro()
        val b = repro()
        assertContentEquals(a, b)
        val locale = Locale.getDefault()
        val zone = TimeZone.getDefault()
        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"))
            TimeZone.setDefault(TimeZone.getTimeZone("Asia/Kolkata"))
            assertContentEquals(a, repro())
        } finally {
            Locale.setDefault(locale)
            TimeZone.setDefault(zone)
        }
        val text = a.toString(Charsets.UTF_8)
        assertFalse("\"timestamp\"" in text, "no timestamp with --reproducible")
        assertTrue(text.endsWith("}\n") && '\r' !in text && a[0] == '{'.code.toByte(), "UTF-8 without BOM, LF, final newline")
        assertTrue(text.startsWith("{\n  \"bomFormat\": \"CycloneDX\",\n  \"specVersion\": \"1.7\",\n"), "2-space indent")
    }

    @Test
    fun `the CBOM written piece by piece is the text of the whole tree`() {
        val full = Fx.inventory()
        for (inv in listOf(full, full.copy(assets = emptyList()), full.copy(assets = emptyList(), components = emptyList()))) {
            val tree = CycloneDxWriter.encode(CycloneDxWriter.document(Fx.ctx(inv)), "") + "\n"
            assertEquals(tree, repro(inv).toString(Charsets.UTF_8), "${inv.assets.size} assets, ${inv.components.size} components")
        }
    }

    @Test
    fun `reproducible serial is the A8 UUID v5`() {
        val inv = withOptions("supplier" to "Example Fintech Pvt Ltd", "jobs" to "4")
        val name = CdxSerial.name(inv)
        val hash = Hashing.sha256Hex("{\"as-of\":\"2027-04-16\",\"supplier\":\"Example Fintech Pvt Ltd\"}")
        assertEquals("${Fx.SHA}|0.1.0|cbomatic-default@2026.12.0|$hash|-", name)
        val s = serial(inv)
        assertEquals("urn:uuid:${CdxSerial.v5(CdxSerial.NAMESPACE, name)}", s)
        assertEquals(5, UUID.fromString(s.removePrefix("urn:uuid:")).version())
    }

    @Test
    fun `a changed as-of, supplement, product flag or tool version changes the serial, excluded options do not`() {
        val base = withOptions("supplier" to "A", "jobs" to "1")
        val s0 = serial(base)
        assertEquals(s0, serial(base), "stable")
        assertNotEquals(s0, serial(base.copy(runInfo = base.runInfo.copy(asOf = LocalDate.of(2027, 4, 17)))), "as-of")
        assertNotEquals(s0, serial(base.copy(runInfo = base.runInfo.copy(supplementSha256 = "ab".repeat(32)))), "supplement")
        val other = "cd".repeat(32)
        assertNotEquals(
            serial(base.copy(runInfo = base.runInfo.copy(supplementSha256 = "ab".repeat(32)))),
            serial(base.copy(runInfo = base.runInfo.copy(supplementSha256 = other))),
            "a different supplement",
        )
        assertNotEquals(s0, serial(withOptions("supplier" to "B", "jobs" to "1")), "product flag")
        assertNotEquals(s0, serial(withOptions("supplier" to "A", "jobs" to "1", "subject-name" to "PayKit")), "subject flag")
        assertNotEquals(s0, serial(base.copy(toolInfo = base.toolInfo.copy(version = "0.1.1"))), "tool version")
        assertNotEquals(s0, serial(base.copy(toolInfo = base.toolInfo.copy(rulePack = base.toolInfo.rulePack.copy(version = "2027.01.0")))), "rule pack")
        assertEquals(
            s0,
            serial(withOptions("supplier" to "A", "jobs" to "8", "output" to "x", "force" to "true", "format" to "csv", "timeout" to "10m", "temp-dir" to "t", "quiet" to "true", "verbose" to "true", "bundle" to "true", "reproducible" to "true")),
            "excluded options",
        )
        assertEquals(s0, serial(withOptions("supplier" to "A", "jobs" to "1", "as-of" to "1999-01-01")), "as-of is always the run's evaluation date")
    }

    @Test
    fun `default mode - only timestamp and serialNumber differ between runs`() {
        val ctx1 = Fx.ctx { it.copy(reproducible = false, timestamp = Instant.parse("2027-04-16T09:30:00Z")) }
        val ctx2 = Fx.ctx { it.copy(reproducible = false, timestamp = Instant.parse("2027-04-16T11:45:07Z")) }
        val a = CycloneDxWriter.write(ctx1) { UUID.randomUUID() }.toString(Charsets.UTF_8)
        val b = CycloneDxWriter.write(ctx2) { UUID.randomUUID() }.toString(Charsets.UTF_8)
        assertNotEquals(a, b)
        val la = a.split('\n')
        val lb = b.split('\n')
        assertEquals(la.size, lb.size)
        val differing = la.indices.filter { la[it] != lb[it] }.map { la[it].trim().substringBefore(':') }
        assertEquals(listOf("\"serialNumber\"", "\"timestamp\""), differing)
        val serial = CdxTest.doc(ctx1, UUID.randomUUID()).str("serialNumber")
        assertEquals(4, UUID.fromString(serial.removePrefix("urn:uuid:")).version(), "random UUID v4 by default")
    }

    @Test
    fun `UUID v5 implementation matches the RFC 4122 reference and the CBOMatic namespace is fixed`() {
        val dns = UUID.fromString("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
        assertEquals(UUID.fromString("886313e1-3b8a-5372-9b90-0c9aee199e5d"), CdxSerial.v5(dns, "python.org"))
        assertEquals(CdxSerial.v5(CdxSerial.URL_NAMESPACE, "urn:cbomatic:serial"), CdxSerial.NAMESPACE)
        assertEquals(5, CdxSerial.NAMESPACE.version())
        assertEquals(2, CdxSerial.NAMESPACE.variant())
    }
}
