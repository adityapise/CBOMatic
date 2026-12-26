package dev.cbomatic.cli

import dev.cbomatic.api.Hashing
import dev.cbomatic.engine.runner.UsageException
import dev.cbomatic.engine.supplement.SupplementAsset
import dev.cbomatic.engine.supplement.SupplementLoader
import dev.cbomatic.engine.supplement.SupplementProduct
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir

/** The v0.1 supplement schema (§8.9): strict fields, CycloneDX enums and date-times, CBM-E009 with the line number. */
class SupplementLoaderTest {
    @TempDir
    lateinit var dir: Path

    private fun parse(text: String) = SupplementLoader.parse(text.toByteArray(Charsets.UTF_8))

    private fun e009(text: String): String {
        val e = assertFailsWith<UsageException> { parse(text) }
        assertEquals("CBM-E009", e.code)
        return e.message.orEmpty().removePrefix("CBM-E009: ")
    }

    @Test
    fun `the example file loads`() {
        val bytes = Files.readAllBytes(CliFx.repoRoot.resolve("examples").resolve("supplement.example.yaml"))
        val s = SupplementLoader.parse(bytes)
        assertEquals(SupplementProduct("PayKit", "4.2.0", "Example Fintech Pvt Ltd", "India", "Proprietary", "Compliance team", null), s.product)
        assertEquals(
            listOf(SupplementAsset("keydef:auth-key:3f9a0c1d2e4b5a69", "auth_key", "active", "2026-11-01T00:00:00Z", "2026-11-01T00:00:00Z")),
            s.supplement.assets,
        )
        assertEquals(Hashing.sha256Hex(bytes), s.supplement.sha256)
    }

    @Test
    fun `unknown field names the field and its line`() {
        val msg = e009("schemaVersion: 1\nproduct:\n  supplier: \"X\"\n  vendor: \"Y\"\n")
        assertTrue(msg.startsWith("Supplement line 4: unknown field 'product.vendor'"), msg)
        assertTrue(e009("schemaVersion: 1\nassets:\n  - bomRef: a\n    owner: me\n").startsWith("Supplement line 4: unknown field 'assets[].owner'"))
        assertTrue(e009("schemaVersion: 1\nextra: 1\n").startsWith("Supplement line 2: unknown field 'extra'"))
    }

    @Test
    fun `state must be a CycloneDX value - expired and revoked map to deactivated and compromised`() {
        fun state(v: String) = parse("schemaVersion: 1\nassets:\n  - bomRef: a\n    state: $v\n").supplement.assets.single().state
        assertEquals("deactivated", state("expired"))
        assertEquals("compromised", state("revoked"))
        assertEquals("pre-activation", state("Pre-Activation"))
        SupplementLoader.STATES.forEach { assertEquals(it, state(it)) }
        assertTrue(e009("schemaVersion: 1\nassets:\n  - bomRef: a\n    state: retired\n").startsWith("Supplement line 4: state must be one of"))
    }

    @Test
    fun `date-times need RFC 3339 with an offset and are written in UTC`() {
        fun created(v: String) = parse("schemaVersion: 1\nassets:\n  - bomRef: a\n    creationDate: $v\n").supplement.assets.single().creationDate
        assertEquals("2026-10-31T18:30:00Z", created("2026-11-01T00:00:00+05:30"))
        assertEquals("2026-11-01T00:00:00.500Z", created("2026-11-01T00:00:00.5Z"))
        for (bad in listOf("2026-11-01T00:00:00", "2026-11-01", "2026-11-01T00:00Z", "2026-13-01T00:00:00Z", "\"01/11/2026\"")) {
            val msg = e009("schemaVersion: 1\nassets:\n  - bomRef: a\n    creationDate: $bad\n")
            assertTrue(msg.startsWith("Supplement line 4: creationDate must be a date-time"), "$bad: $msg")
        }
    }

    @Test
    fun `schema version, types, duplicates and YAML rules`() {
        assertTrue(e009("product: {}\n").contains("schemaVersion: 1 is missing"))
        assertTrue(e009("schemaVersion: 2\n").startsWith("Supplement line 1: schemaVersion must be 1"))
        assertTrue(e009("schemaVersion: 1\nproduct: [a]\n").startsWith("Supplement line 2: product must be a map"))
        assertTrue(e009("schemaVersion: 1\nassets:\n  - id: x\n").contains("assets entry without bomRef"))
        assertTrue(e009("schemaVersion: 1\nassets:\n  - bomRef: a\n  - bomRef: a\n").startsWith("Supplement line 4: bomRef appears twice"))
        assertTrue(e009("schemaVersion: 1\nproduct:\n  license: true\n").startsWith("Supplement line 3: product.license must be text"))
        assertTrue(e009("schemaVersion: 1\nproduct: &p {}\n").contains("anchors and aliases are not allowed"))
        assertTrue(e009("schemaVersion: 1\nschemaVersion: 1\n").startsWith("Supplement line 2: duplicate key"))
        assertTrue(e009("schemaVersion: 1\nproduct:\n  appSigningCertSha256: \"zz\"\n").contains("must be 64 hex characters"))
    }

    @Test
    fun `empty values count as absent, numbers as text, cert hex normalised`() {
        val s = parse("schemaVersion: 1\nproduct:\n  license:\n  version: 4.2\n  appSigningCertSha256: \"${"AB:".repeat(31)}AB\"\nassets:\n")
        assertEquals(SupplementProduct(version = "4.2", appSigningCertSha256 = "ab".repeat(32)), s.product)
        assertEquals(emptyList(), s.supplement.assets)
    }

    @Test
    fun `a missing file is CBM-E009 too, without the path`() {
        val e = assertFailsWith<UsageException> { SupplementLoader.load(dir.resolve("none.yaml")) }
        assertEquals("CBM-E009: Supplement: cannot read the file.", e.message)
    }

    @Test
    fun `through the CLI - unknown field gives CBM-E009 exit 2 naming it and the line`() {
        Files.writeString(dir.resolve("s.yaml"), "schemaVersion: 1\nproduct:\n  suplier: \"X\"\n")
        val (code, rec, plan) = CliFx.plan(dir, "scan", "app.apk", "--supplement", "s.yaml")
        assertEquals(2, code)
        assertEquals(null, plan)
        assertTrue(rec.errText.startsWith("CBM-E009 - the supplement file has a mistake: Supplement line 3: unknown field 'product.suplier'"), rec.errText)
    }
}
