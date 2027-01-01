package dev.cbomatic.analyzers.material

import dev.cbomatic.analyzers.material.MaterialTestSupport.scanApk
import dev.cbomatic.api.CertificateFound
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.LibraryFound
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.PrivateKeyFound
import dev.cbomatic.api.Usage
import dev.cbomatic.engine.knowledge.KnowledgeLoader
import dev.cbomatic.fixtures.CertBuilder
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
        assertEquals(OwnerHint.ScriptBundle("assets/index.android.bundle"), lib.componentHint)
    }

    @Test
    fun `several libraries are sorted, markers inside strings count, and escapes are decoded first`() {
        val js = "new JSEncrypt();var k=KJUR.crypto;x=\"nacl.box\";y='Crypto\\u004AS';"
        assertEquals(listOf("crypto-js", "jsencrypt", "jsrsasign", "tweetnacl"), libs("assets/www/app.js", js).map { it.name })
    }

    @Test
    fun `in real Hermes bytecode app code that only calls a library does not name it`() {
        // libs.js calls forge.pki.rsa and new JSEncrypt(): neither library's own code is in the file (H04).
        for (version in HermesFiles.VERSIONS) {
            val run = scanApk(mapOf("assets/index.android.bundle" to HermesFiles.binary(version, "libs")), FakeContext(knowledge = knowledge))
            assertEquals(emptyList(), run.all<LibraryFound>().map { it.name }, version.toString())
        }
    }

    @Test
    fun `a marker with a letter or digit next to it does not count`() {
        assertTrue(libs("assets/index.android.bundle", "var MyCryptoJSX = 1; KJUR2 = 0; aRNRSA;").isEmpty())
    }

    @Test
    fun `JavaScript outside the known folders is searched for libraries too`() {
        assertEquals(listOf("crypto-js"), libs("assets/js/app.min.js", "CryptoJS.DES.encrypt(m, k)").map { it.name })
    }

    @Test
    fun `a key joined with plus signs is found beside a plain certificate, once, and stays masked`() {
        val kp = CertBuilder.rsa()
        val cert = CertBuilder.selfSigned(kp)
        val key = CertBuilder.pem("PRIVATE KEY", kp.private.encoded)
        val lines = key.lines().filter { it.isNotEmpty() }
        val joined = lines.joinToString(" +\n") { "\"$it\\n\"" }
        val plainCert = "var c = `${CertBuilder.pem("CERTIFICATE", cert)}`;\n"
        for (path in listOf("assets/js/app.min.js", "assets/www/app.js")) {
            // Joined, and written plainly: one key either way.
            for (js in listOf("${plainCert}var k = $joined;", "${plainCert}var p = `$key`;\n")) {
                val run = scanApk(mapOf(path to js.toByteArray()))
                val found = run.all<PrivateKeyFound>().single()
                assertEquals("RSA", found.keyType, path)
                assertTrue("<redacted" in found.loc.symbol!!)
                assertEquals(1, run.all<CertificateFound>().size, path)
                assertTrue(lines.subList(1, lines.size - 1).none { it in run.serialised() }, "key bytes in output")
            }
        }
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
