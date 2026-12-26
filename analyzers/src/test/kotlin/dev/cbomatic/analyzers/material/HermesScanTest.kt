package dev.cbomatic.analyzers.material

import dev.cbomatic.analyzers.material.MaterialTestSupport.b64
import dev.cbomatic.analyzers.material.MaterialTestSupport.scanApk
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.LibraryFound
import dev.cbomatic.api.PinFound
import dev.cbomatic.api.PublicKeyFound
import dev.cbomatic.engine.knowledge.KnowledgeLoader
import dev.cbomatic.fixtures.CertBuilder
import dev.cbomatic.fixtures.HbcBuilder
import dev.cbomatic.fixtures.HbcBuilder.DELTA_MAGIC
import dev.cbomatic.fixtures.HbcBuilder.MAGIC
import dev.cbomatic.fixtures.HbcBuilder.hbc
import dev.cbomatic.fixtures.android.FakeContext
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.extension
import kotlin.io.path.isDirectory
import kotlin.io.path.listDirectoryEntries
import kotlin.io.path.name
import kotlin.io.path.readBytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue

/**
 * §5.5 Hermes row: HBC by magic (any bytecode version), scanned as bytes. Until the A.18 test file compiled with
 * Hermes 0.14.0 is checked in, the files here are built in code by [HbcBuilder].
 */
class HermesScanTest {
    private val spki = b64(CertBuilder.ec().public.encoded)

    @Test
    fun `an HBC bundle with an embedded base64 SPKI is found`() {
        val run = scanApk(mapOf("assets/index.android.bundle" to hbc("useState", spki, "render")))
        val key = run.all<PublicKeyFound>().single()
        assertEquals(spki, key.spkiBase64)
        assertEquals(Confidence.MEDIUM, key.confidence)
        assertEquals("assets/index.android.bundle", key.loc.file)
        assertTrue(run.diagnostics.isEmpty(), run.codes().toString())
    }

    @Test
    fun `the delta magic and any file name are recognised`() {
        val key = scanApk(mapOf("assets/app.data" to hbc(spki, magic = DELTA_MAGIC))).all<PublicKeyFound>().single()
        assertEquals(spki, key.spkiBase64)
        assertTrue(JsMaterial.isHbc(hbc(magic = MAGIC)))
        assertTrue(!JsMaterial.isHbc(byteArrayOf(0xC6.toByte(), 0x1F)))
    }

    @Test
    fun `UTF-16LE strings are read with their byte offset`() {
        val bytes = hbc("Ünïcode-free ascii", utf16 = listOf("é$spki"))
        // The analyzer clears the bytes it read: pass a copy.
        val key = scanApk(mapOf("assets/index.android.bundle" to bytes.copyOf())).all<PublicKeyFound>().single()
        assertEquals(spki, key.spkiBase64)
        val at = bytes.indices.first { i -> spki.toByteArray(Charsets.UTF_16LE).let { s -> s.indices.all { bytes[i + it] == s[it] } } }
        assertEquals(at.toLong(), key.loc.offset)
    }

    @Test
    fun `pins and JS markers in HBC strings are found`() {
        val pin = "sha256/" + "C".repeat(42) + "w="
        val ctx = FakeContext(knowledge = KnowledgeLoader.bundled())
        // String storage has no separators: the marker needs a non-alphanumeric neighbour (A.16 token rule).
        val run = scanApk(mapOf("assets/index.android.bundle" to hbc("CryptoJS", ".AES", pin)), ctx)
        val p = run.all<PinFound>().single()
        assertEquals(JsMaterial.SOURCE_HBC, p.source)
        assertEquals("crypto-js", run.all<LibraryFound>().single().name)
    }

    @Test
    fun `in Hermes a long marker glued to other strings counts, a short one does not`() {
        val ctx = FakeContext(knowledge = KnowledgeLoader.bundled())
        // "encryptCryptoJSdecrypt" and "xJSEncryptY": glued on both sides; "aKJURb" and "zRNRSAz" are too short to trust.
        val run = scanApk(mapOf("assets/index.android.bundle" to hbc("encryptCryptoJSdecrypt", "xJSEncryptY", "aKJURb", "zRNRSAz")), ctx)
        assertEquals(listOf("crypto-js", "jsencrypt"), run.all<LibraryFound>().map { it.name })
    }

    @Test
    fun `in a plain JS bundle a glued marker still does not count`() {
        val ctx = FakeContext(knowledge = KnowledgeLoader.bundled())
        val run = scanApk(mapOf("assets/index.android.bundle" to "var encryptCryptoJSdecrypt = 1;".toByteArray()), ctx)
        assertTrue(run.all<LibraryFound>().isEmpty())
    }

    @Test
    fun `glued rule - length limit`() {
        assertTrue(JsMaterial.containsGlued("xCryptoJSx", "CryptoJS"))
        assertTrue(!JsMaterial.containsGlued("xKJURx", "KJUR"))
        assertTrue(!JsMaterial.containsGlued("xcryptojsx", "CryptoJS"))
    }

    @Test
    fun `the checked-in Hermes 0_14_0 test file (A_18), when present, holds an SPKI that is found`() {
        val dir = Path.of("..", "engine", "src", "test", "resources", "hbc")
        val files = if (dir.isDirectory()) dir.listDirectoryEntries().filter { it.extension == "hbc" && Files.isRegularFile(it) } else emptyList()
        assumeTrue(files.isNotEmpty(), "A.18 HBC file not checked in yet")
        for (f in files.sortedBy { it.name }) {
            val bytes = f.readBytes()
            assertTrue(JsMaterial.isHbc(bytes), "${f.name} has the HBC magic")
            assertTrue(scanApk(mapOf("assets/index.android.bundle" to bytes)).all<PublicKeyFound>().isNotEmpty(), f.name)
        }
    }
}
