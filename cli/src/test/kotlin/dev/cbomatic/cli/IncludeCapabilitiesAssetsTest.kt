package dev.cbomatic.cli

import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.io.TempDir

/** A.8 `--include-capabilities`: the algorithms a detected library is known to provide become assets, never observed use. */
class IncludeCapabilitiesAssetsTest {
    @TempDir
    lateinit var dir: Path

    private fun file(tree: Path, name: String): Path = tree.resolve("submission").resolve(name)
    private fun name(c: JsonObject): String = c.getValue("name").jsonPrimitive.content
    private fun ref(c: JsonObject): String = c.getValue("bom-ref").jsonPrimitive.content

    @Test
    fun `library algorithms of the Kotlin zoo app become CAPABILITY assets`() {
        val golden = CbomView(file(Golden.ZOO_KOTLIN_R8.dir, CBOM))
        val before = golden.components.map(::ref).toSet()
        val tree = Goldens.scan(Golden.ZOO_KOTLIN_R8, dir, "--include-capabilities")
        val cbom = CbomView(file(tree, CBOM))

        val library = golden.components.single { "ML-KEM-768" in golden.property(it, "capabilities").orEmpty() }
        assertEquals("AES; ChaCha20-Poly1305; ECDSA; ML-KEM-768; RSA", golden.property(library, "capabilities"))

        val now = cbom.components.associateBy(::ref)
        assertEquals(emptySet(), before - now.keys, "every component of the default scan is still there")
        val added = (now.keys - before).map(now::getValue)
        assertTrue(added.all { "cryptoProperties" in it && cbom.property(it, "usage") == "CAPABILITY" }, added.map(::name).toString())

        // The library provides each of them: as a new asset, or as the one the app already uses.
        val provided = cbom.provides(ref(library)).map { name(now.getValue(it)) }
        assertEquals(listOf("AES", "ChaCha20-Poly1305", "ECDSA", "ML-KEM-768", "RSA"), provided.sorted())

        // Not observed use: the CERT-In tables are the same as without the option.
        listOf("certin-algorithms.csv", "certin-keys.csv", "certin-protocols.csv", "certin-certificates.csv").forEach {
            assertContentEquals(Files.readAllBytes(file(Golden.ZOO_KOTLIN_R8.dir, it)), Files.readAllBytes(file(tree, it)), it)
        }
    }

    @Test
    fun `without the option every output is byte-identical to the golden`() {
        if (Goldens.updating) return // GoldenTest rewrites them in the same run
        assertNull(OutputTree.read(Golden.ZOO_KOTLIN_R8.dir).difference(OutputTree.read(Goldens.scan(Golden.ZOO_KOTLIN_R8, dir))))
    }

    private companion object {
        const val CBOM = "cbom.cdx.json"
    }
}
