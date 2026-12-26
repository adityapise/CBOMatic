package dev.cbomatic.analyzers.material

import dev.cbomatic.analyzers.material.MaterialTestSupport.scanApk
import dev.cbomatic.api.CertificateFound
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.InputFact
import dev.cbomatic.api.PrivateKeyFound
import dev.cbomatic.fixtures.CertBuilder
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class KeystoreDetectTest {
    private val password = "changeit".toCharArray()
    private val kp = CertBuilder.rsa()
    private val cert = CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(CertBuilder.selfSigned(kp))) as X509Certificate

    /** A real keystore of [type] with one key entry and one trusted certificate (JDK providers; test code only). */
    private fun keystore(type: String): ByteArray {
        val ks = KeyStore.getInstance(type)
        ks.load(null, null)
        ks.setKeyEntry("signing", kp.private, password, arrayOf(cert))
        ks.setCertificateEntry("ca", cert)
        return ByteArrayOutputStream().also { ks.store(it, password) }.toByteArray()
    }

    /** BKS header as Bouncy Castle writes it: version, 20-byte salt, 1024 + n iterations, then entries. */
    private fun bks(version: Int = 2, salt: Int = 20, iterations: Int = 1500): ByteArray =
        ByteBuffer.allocate(12 + salt + 64).putInt(version).putInt(salt).put(ByteArray(salt) { 7 }).putInt(iterations).put(ByteArray(64) { 1 }).array()

    @Test
    fun `JKS, JCEKS and PKCS12 are detected by magic and PFX version 3, contents never read`() {
        val run = scanApk(
            mapOf(
                "assets/app.jks" to keystore("JKS"),
                "assets/app.jceks" to keystore("JCEKS"),
                "res/raw/client.p12" to keystore("PKCS12"),
                "assets/renamed.dat" to keystore("PKCS12"),
            ),
        )
        val facts = run.all<InputFact>().associateBy { it.loc.file }
        assertEquals("JKS keystore present, contents not readable", facts.getValue("assets/app.jks").detail)
        assertEquals("JCEKS keystore present, contents not readable", facts.getValue("assets/app.jceks").detail)
        assertEquals("PKCS12 keystore present, contents not readable", facts.getValue("res/raw/client.p12").detail)
        assertEquals("PKCS12 keystore present, contents not readable", facts.getValue("assets/renamed.dat").detail)
        facts.values.forEach {
            assertEquals(MaterialScanner.KEYSTORE, it.code)
            assertEquals(Confidence.HIGH, it.confidence)
        }
        // Never opened: no certificate or key from inside a keystore, and no diagnostic.
        assertTrue(run.all<CertificateFound>().isEmpty())
        assertTrue(run.all<PrivateKeyFound>().isEmpty())
        assertTrue(run.diagnostics.isEmpty())
    }

    @Test
    fun `BKS header gives a possible keystore at LOW confidence`() {
        val run = scanApk(mapOf("res/raw/trust.bks" to bks(), "assets/blob.bin" to bks(version = 1), "assets/store.keystore" to bks(salt = 16, iterations = 5000)))
        val facts = run.all<InputFact>()
        assertEquals(3, facts.size)
        facts.forEach {
            assertEquals(MaterialScanner.POSSIBLE_KEYSTORE, it.code)
            assertEquals(Confidence.LOW, it.confidence)
            assertEquals("possible keystore (BKS header), contents not readable", it.detail)
        }
    }

    @Test
    fun `headers that do not fit are not keystores`() {
        val badJksVersion = ByteBuffer.allocate(16).putInt(0xFEEDFEED.toInt()).putInt(7).array()
        assertEquals(null, KeystoreSniffer.sniff(badJksVersion, "jks"))
        // An unusual BKS salt or iteration count counts only when the file name says keystore.
        assertEquals(null, KeystoreSniffer.sniff(bks(salt = 16, iterations = 5000), "bin"))
        assertEquals(null, KeystoreSniffer.sniff(bks(salt = 200), "bks"))
        assertEquals(null, KeystoreSniffer.sniff(byteArrayOf(0, 0, 0, 2, 0x7f, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8), "bks"))
        // PFX version other than 3.
        assertEquals(null, KeystoreSniffer.sniff(byteArrayOf(0x30, 0x05, 0x02, 0x01, 0x02, 0x30, 0x00), "p12"))
        val random = Random(14)
        repeat(500) {
            val b = random.nextBytes(random.nextInt(0, 64))
            val hit = KeystoreSniffer.sniff(b, null)
            assertTrue(hit == null || hit.possible, "random bytes are never a definite keystore")
        }
    }
}
