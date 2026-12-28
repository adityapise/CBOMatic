package dev.cbomatic.analyzers.material

import dev.cbomatic.analyzers.material.MaterialTestSupport.scanApk
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.LibraryFound
import dev.cbomatic.api.Usage
import dev.cbomatic.engine.knowledge.KnowledgeLoader
import dev.cbomatic.fixtures.android.FakeContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** (cut item 8) JS library markers from `js-markers.yaml` (A.16): CAPABILITY, LOW, LIBRARY, ecosystem js. */
class JsMarkerTest {
    private val knowledge = KnowledgeLoader.bundled()

    private fun libs(path: String, js: String): List<LibraryFound> =
        scanApk(mapOf(path to js.toByteArray()), FakeContext(knowledge = knowledge)).all<LibraryFound>()

    @Test
    fun `a crypto-js marker gives a CAPABILITY library component with the passphrase note`() {
        val lib = libs("assets/index.android.bundle", "var c=CryptoJS.AES.encrypt(msg, 'secret');").single()
        assertEquals("crypto-js", lib.name)
        assertEquals(Usage.CAPABILITY, lib.usage)
        assertEquals(Confidence.LOW, lib.confidence)
        assertEquals(ComponentKind.LIBRARY, lib.kind)
        assertEquals(JsMaterial.ECOSYSTEM_JS, lib.ecosystem)
        assertEquals(listOf("JS-CRYPTOJS-PASSPHRASE"), lib.notes)
        assertEquals(listOf("CryptoJS"), lib.markers)
        assertEquals("assets/index.android.bundle", lib.loc.file)
    }

    @Test
    fun `several libraries are sorted, markers inside strings count, and escapes are decoded first`() {
        val js = "new JSEncrypt();var k=KJUR.crypto;x=\"nacl.box\";y='Crypto\\u004AS';"
        assertEquals(listOf("crypto-js", "jsencrypt", "jsrsasign", "tweetnacl"), libs("assets/www/app.js", js).map { it.name })
    }

    @Test
    fun `in real Hermes bytecode a property path is split, so forge_pki in app code does not match`() {
        // libs.js calls forge.pki.rsa: the string table holds "forge" and "pki" apart. JSEncrypt is one identifier.
        for (version in HermesFiles.VERSIONS) {
            val run = scanApk(mapOf("assets/index.android.bundle" to HermesFiles.binary(version, "libs")), FakeContext(knowledge = knowledge))
            assertEquals(listOf("jsencrypt"), run.all<LibraryFound>().map { it.name }, version.toString())
        }
    }

    @Test
    fun `a marker with a letter or digit next to it does not count`() {
        assertTrue(libs("assets/index.android.bundle", "var MyCryptoJSX = 1; KJUR2 = 0; aRNRSA;").isEmpty())
    }

    @Test
    fun `markers in files that are not JS bundles are not read`() {
        assertTrue(libs("assets/readme.txt", "CryptoJS JSEncrypt").isEmpty())
    }

    @Test
    fun `token rule - underscores and dots are not letters`() {
        assertTrue(JsMaterial.containsToken("_CryptoJS_", "CryptoJS"))
        assertTrue(JsMaterial.containsToken("x.forge.pki.rsa", "forge.pki"))
        assertTrue(!JsMaterial.containsToken("CryptoJS1", "CryptoJS"))
    }
}
