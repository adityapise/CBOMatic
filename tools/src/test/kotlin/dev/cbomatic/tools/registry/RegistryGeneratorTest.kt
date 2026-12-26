package dev.cbomatic.tools.registry

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.security.MessageDigest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.io.TempDir

/** A.13: the registry generator is reproducible and the checked-in `algorithms.json` is its current output. */
class RegistryGeneratorTest {
    private val vendor: Path = Paths.get(requireNotNull(System.getProperty("cbomatic.registryVendorDir")))
    private val checkedIn: Path = Paths.get(requireNotNull(System.getProperty("cbomatic.registryOutput")))

    @Test
    fun `two runs give identical bytes`(@TempDir tmp: Path) {
        val a = tmp.resolve("a.json")
        val b = tmp.resolve("b.json")
        RegistryGenerator.write(vendor, a)
        RegistryGenerator.write(vendor, b)
        assertContentEquals(Files.readAllBytes(a), Files.readAllBytes(b))
    }

    @Test
    fun `checked-in algorithms_json equals a fresh run (run generateRegistry after changing the vendored files)`() {
        assertEquals(RegistryGenerator.generate(vendor), Files.readAllBytes(checkedIn).toString(Charsets.UTF_8))
    }

    @Test
    fun `output is UTF-8 with LF line ends and a final newline`() {
        val text = RegistryGenerator.generate(vendor)
        assertFalse('\r' in text)
        assertTrue(text.endsWith("}\n"))
    }

    @Test
    fun `vendored files are byte-identical to tag 1_7_2`() {
        val expected = mapOf(
            RegistryGenerator.DEFS to "cc1708791ff88378893d75928a48568d92e25f010c8bdd5eda403470a1961146",
            RegistryGenerator.DEFS_SCHEMA to "027b059a729a06d591bac79a584ef04f83fc32d91a826fdba6ad3c98a10e5b44",
            RegistryGenerator.BOM_SCHEMA to "73308edec3ab2d38bfffd993e96a042b594314143b6971a6e9ed98bbb6bd76ce",
        )
        for ((file, sha) in expected) {
            val hex = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(vendor.resolve(file))).joinToString("") { "%02x".format(it.toInt() and 0xff) }
            assertEquals(sha, hex, file)
        }
    }

    @Test
    fun `families are sorted and carry the 1_7 enums`() {
        val doc = Json.parseToJsonElement(RegistryGenerator.generate(vendor)).jsonObject
        val families = doc.getValue("families").jsonArray.map { it.jsonObject.getValue("family").jsonPrimitive.content }
        assertEquals(families.sorted(), families)
        assertEquals(98, families.size)
        val enums = doc.getValue("enums").jsonObject
        assertEquals(
            listOf("algorithmFamily", "cryptoFunctions", "ellipticCurve", "mode", "padding", "primitive"),
            enums.keys.toList(),
        )
        val primitives = enums.getValue("primitive").jsonArray.map { it.jsonPrimitive.content }
        assertTrue("ae" in primitives && "key-wrap" in primitives)
        val notInEnum = doc.getValue("families").jsonArray.map { it.jsonObject }
            .filter { it.getValue("inFamilyEnum").jsonPrimitive.content == "false" }.map { it.getValue("family").jsonPrimitive.content }
        assertEquals(listOf("ANSI-KDF", "RSA-X931", "SP800-56C", "SSH-KDF", "TLS-PRF"), notInEnum)
    }
}
