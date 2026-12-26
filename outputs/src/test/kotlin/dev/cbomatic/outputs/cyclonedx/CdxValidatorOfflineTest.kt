package dev.cbomatic.outputs.cyclonedx

import dev.cbomatic.api.Hashing
import dev.cbomatic.outputs.Fx
import dev.cbomatic.outputs.schema.CdxValidator
import dev.cbomatic.outputs.schema.OfflineIriRefused
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail
import org.junit.jupiter.api.io.TempDir

class CdxValidatorOfflineTest {
    /** Reaches every external `$ref` of the bom schema: spdx (licence id), cryptography-defs (family, curve), jsf (signature). */
    private val reachesAll = """
        {"bomFormat":"CycloneDX","specVersion":"1.7","version":1,
         "components":[
           {"type":"library","name":"x","licenses":[{"license":{"id":"Apache-2.0"}}]},
           {"type":"cryptographic-asset","name":"ECDSA-P-256","cryptoProperties":{"assetType":"algorithm",
             "algorithmProperties":{"primitive":"signature","algorithmFamily":"ECDSA","ellipticCurve":"nist/P-256"}}}],
         "signature":{"algorithm":"ES256","value":"AAAA"}}
    """.trimIndent()

    private val bomSchema: String = CdxValidator.resource("bom-1.7.schema.json").use { it.readBytes().toString(Charsets.UTF_8) }

    @Test
    fun `the four bundled schemas are byte-identical to the M0-05 copies`() {
        val expected = mapOf(
            "bom-1.7.schema.json" to "73308edec3ab2d38bfffd993e96a042b594314143b6971a6e9ed98bbb6bd76ce",
            "cryptography-defs.schema.json" to "027b059a729a06d591bac79a584ef04f83fc32d91a826fdba6ad3c98a10e5b44",
            "spdx.schema.json" to "4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359",
            "jsf-0.82.schema.json" to "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
        )
        assertEquals(expected.keys.sorted(), CdxValidator.SCHEMA_MAP.values.sorted())
        expected.forEach { (file, sha) -> assertEquals(sha, CdxValidator.resource(file).use { Hashing.sha256Hex(it) }, file) }
    }

    @Test
    fun `an instance that reaches every external ref validates offline`() {
        assertEquals(emptyList(), CdxTest.validator.validate(reachesAll))
    }

    @Test
    fun `loading any non-bundled IRI throws`() {
        val evil = mapOf(
            "spdx" to bomSchema.replace("\"\$ref\": \"spdx.schema.json\"", "\"\$ref\": \"https://evil.example.com/spdx.schema.json\""),
            "jsf" to bomSchema.replace("jsf-0.82.schema.json#/definitions/signature", "https://evil.example.com/jsf.json#/definitions/signature"),
            "cryptography-defs" to bomSchema.replace(
                "cryptography-defs.schema.json#/definitions/algorithmFamiliesEnum",
                "http://evil.example.com/defs.json#/definitions/algorithmFamiliesEnum",
            ),
        )
        evil.forEach { (which, schema) ->
            assertTrue(schema != bomSchema, "$which: the ref was replaced")
            val e = runCatching { CdxValidator(schema).validate(reachesAll) }.exceptionOrNull() ?: fail("$which: no exception")
            val refused = generateSequence(e) { it.cause }.filterIsInstance<OfflineIriRefused>().firstOrNull()
                ?: fail("$which: expected OfflineIriRefused, got ${e.javaClass.name}")
            assertTrue("evil.example.com" in refused.iri, refused.iri)
        }
    }

    @Test
    fun `a CBOM with a bad enum fails`() {
        val good = CdxTest.text(CdxTest.defaultCtx())
        assertEquals(emptyList(), CdxTest.validator.validate(good))
        val bad = good.replaceFirst("\"assetType\": \"algorithm\"", "\"assetType\": \"algorithmz\"")
        val errors = CdxTest.validator.validate(bad)
        assertTrue(errors.any { it.keyword == "enum" && it.instanceLocation.endsWith("/cryptoProperties/assetType") }, errors.toString())
        val badPrimitive = good.replaceFirst("\"primitive\": \"ae\"", "\"primitive\": \"aead\"")
        assertTrue(CdxTest.validator.validate(badPrimitive).any { it.keyword == "enum" })
    }

    @Test
    fun `date-time format is asserted, including a value without offset`() {
        val good = CdxTest.text(CdxTest.defaultCtx())
        assertTrue("\"2027-04-16T09:30:00Z\"" in good)
        for (bad in listOf("2027-04-16 09:30:00", "2027-13-45T99:00:00Z", "yesterday", "2027-04-16T09:30:00")) {
            val errors = CdxTest.validator.validate(good.replace("\"2027-04-16T09:30:00Z\"", "\"$bad\""))
            assertTrue(errors.any { it.keyword == "format" && it.instanceLocation.endsWith("/metadata/timestamp") }, "$bad: $errors")
        }
        assertEquals(emptyList(), CdxTest.validator.validate(good.replace("\"2027-04-16T09:30:00Z\"", "\"2027-04-16T15:00:00+05:30\"")))
    }

    @Test
    fun `validate a file for the CLI`(@TempDir dir: Path) {
        val ok = dir.resolve("ok.json").also { Files.write(it, CdxTest.bytes(CdxTest.defaultCtx(Fx.ctx()))) }
        assertEquals(emptyList(), CdxTest.validator.validate(ok))
        val withBom = dir.resolve("bom.json").also { Files.write(it, byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte()) + Files.readAllBytes(ok)) }
        assertEquals(emptyList(), CdxTest.validator.validate(withBom))
        val notJson = dir.resolve("x.json").also { Files.writeString(it, "{\"bomFormat\": ") }
        assertEquals(listOf("json"), CdxTest.validator.validate(notJson).map { it.keyword })
        val empty = dir.resolve("e.json").also { Files.writeString(it, " \n") }
        assertEquals(listOf("json"), CdxTest.validator.validate(empty).map { it.keyword })
        val notUtf8 =dir.resolve("y.json").also { Files.write(it, byteArrayOf(0x7B, 0xC3.toByte(), 0x28, 0x7D)) }
        assertEquals(listOf("json"), CdxTest.validator.validate(notUtf8).map { it.keyword })
        val wrong = dir.resolve("z.json").also { Files.writeString(it, "{\"bomFormat\":\"SPDX\",\"specVersion\":\"1.7\"}") }
        assertTrue(CdxTest.validator.validate(wrong).isNotEmpty())
    }
}
