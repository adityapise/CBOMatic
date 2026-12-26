package dev.cbomatic.cli

import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ProxySelector
import java.net.URI
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource

/** `cbomatic validate` (A.6): 0 valid, 1 invalid, 2 not JSON or unreadable (CBM-E014); no network needed (§11.1). */
class ValidateCommandTest {
    @TempDir
    lateinit var dir: Path

    private val golden: Path = Golden.DEMO_BANK.dir.resolve("submission").resolve(NAME)

    private fun validate(bytes: ByteArray): Pair<Int, CliFx.Recorded> {
        Files.write(dir.resolve(NAME), bytes)
        val (code, rec, _) = CliFx.plan(dir, "validate", NAME)
        return code to rec
    }

    private fun assertNotJson(code: Int, rec: CliFx.Recorded) {
        assertEquals(2, code, rec.out.toString())
        assertTrue(rec.errText.startsWith("CBM-E014 - this is not a JSON file, or it cannot be read"), rec.errText)
        assertTrue(rec.out.isEmpty(), rec.out.toString())
    }

    @Test
    fun `a real CBOM is valid - exit 0, also with a byte order mark`() {
        val bytes = Files.readAllBytes(golden)
        for (input in listOf(bytes, "\uFEFF".toByteArray() + bytes)) {
            val (code, rec) = validate(input)
            assertEquals(0, code, rec.out.toString() + rec.errText)
            assertEquals(listOf("VALID $NAME (CycloneDX 1.7.2 schemas)"), rec.outLines)
            assertTrue(rec.errText.isEmpty(), rec.errText)
        }
    }

    @Test
    fun `an invalid CBOM - exit 1, one line per error with its JSON pointer`() {
        val good = Files.readString(golden)
        val bad = good.replaceFirst("\"assetType\": \"algorithm\"", "\"assetType\": \"algorithmz\"")
        assertTrue(bad != good)
        val (code, rec) = validate(bad.toByteArray())
        assertEquals(1, code)
        assertEquals("INVALID $NAME", rec.outLines.first())
        assertTrue(rec.outLines.drop(1).any { it.matches(Regex("  /components/\\d+/cryptoProperties/assetType: .+")) }, rec.out.toString())
        assertTrue(rec.errText.isEmpty(), rec.errText)
    }

    @Test
    fun `at most 50 error lines`() {
        val components = (1..60).joinToString(",") { "{\"type\":\"nonsense\",\"name\":\"c$it\"}" }
        val (code, rec) = validate("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.7\",\"components\":[$components]}".toByteArray())
        assertEquals(1, code)
        assertEquals(51, rec.outLines.size)
    }

    @ParameterizedTest
    @ValueSource(strings = ["[]", "\"text\"", "7", "null", "{}"])
    fun `JSON that is not a CBOM is invalid, not CBM-E014`(json: String) {
        val (code, rec) = validate(json.toByteArray())
        assertEquals(1, code, rec.errText)
        assertEquals("INVALID $NAME", rec.outLines.first())
    }

    @ParameterizedTest
    @ValueSource(strings = ["", "  \n", "not json", "{\"bomFormat\":", "<bom/>", "$MINIMAL trailing", "$MINIMAL$MINIMAL"])
    fun `text that is not JSON is CBM-E014, exit 2`(text: String) {
        val (code, rec) = validate(text.toByteArray())
        assertNotJson(code, rec)
    }

    @Test
    fun `binary data, a folder and a missing file are CBM-E014, exit 2`() {
        val (code, rec) = validate(byteArrayOf(0x50, 0x4b, 3, 4, 0xff.toByte(), 0xfe.toByte()))
        assertNotJson(code, rec)
        Files.createDirectory(dir.resolve("folder"))
        for (name in listOf("folder", "missing.json")) {
            val (c, r, _) = CliFx.plan(dir, "validate", name)
            assertNotJson(c, r)
        }
    }

    /** `cli/build.gradle.kts` gives every test JVM a proxy on a closed port, so a schema download could only fail. */
    @Test
    fun `validation works with the network blocked`() {
        assertEquals("false", System.getProperty("java.net.useSystemProxies"), "run through Gradle")
        for (iri in listOf("http://cyclonedx.org/schema/spdx.schema.json", "https://json-schema.org/draft-07/schema")) {
            val proxy = ProxySelector.getDefault().select(URI(iri)).single()
            assertEquals(Proxy.Type.HTTP, proxy.type(), iri)
            val address = proxy.address() as InetSocketAddress
            assertEquals("127.0.0.1:9", "${address.hostString}:${address.port}", iri)
        }
        val (code, rec) = validate(Files.readAllBytes(golden))
        assertEquals(0, code, rec.out.toString() + rec.errText)
    }

    private companion object {
        const val NAME = "cbom.cdx.json"
        const val MINIMAL = "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.7\"}"
    }
}
