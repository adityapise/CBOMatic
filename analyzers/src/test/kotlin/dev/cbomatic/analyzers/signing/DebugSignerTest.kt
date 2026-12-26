package dev.cbomatic.analyzers.signing

import dev.cbomatic.analyzers.cert.CertLimits
import dev.cbomatic.analyzers.cert.CertParsing
import dev.cbomatic.analyzers.manifest.ManifestAnalyzer
import dev.cbomatic.api.Hashing
import dev.cbomatic.fixtures.CertBuilder
import dev.cbomatic.fixtures.android.FakeContext
import dev.cbomatic.fixtures.android.MapArtifactView
import java.util.Date
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** A.16 debug signer (CBM-W001, CERT-DEBUG-SIGNER input) and the signer expiry signal (SIGN-CERT-EXPIRED input). */
class DebugSignerTest {
    private val kp = Signing.rsaA.kp

    @Test
    fun `debug subject matches in any RDN order and case`() {
        listOf("C=US, O=Android, CN=Android Debug", "CN=Android Debug, O=Android, C=US", "cn=android debug, o=ANDROID, c=us").forEach {
            assertTrue(SignerCerts.isDebug(CertBuilder.selfSigned(kp, it)), it)
        }
    }

    @Test
    fun `an extra RDN or another name is not the debug signer`() {
        listOf("C=US, O=Android, CN=Android Debug, OU=Mobile", "C=US, O=Android, CN=Android Release", "O=Android, CN=Android Debug").forEach {
            assertFalse(SignerCerts.isDebug(CertBuilder.selfSigned(kp, it)), it)
        }
    }

    /** Bouncy Castle reads the first field without looking at the length (found by Asn1FuzzTest). */
    @Test
    fun `a certificate with an empty body is malformed for every reader`() {
        val der = byteArrayOf(0x30, 6, 0x30, 0, 0x30, 0, 3, 0)
        val limits = FakeContext.DEFAULT_LIMITS
        assertEquals(listOf(CertParsing.MALFORMED), CertParsing.parse(der, CertLimits(limits.maxCertBytes, 10, 1000)).problems)
        assertIs<KeyCheck.Unsupported>(KeyLimits.checkCertificate(der, limits, 1000))
        assertNull(SignerCerts.spki(der))
    }

    /** Bouncy Castle decodes names and times lazily and throws then (found by Asn1FuzzTest). */
    @Test
    fun `a name that is not UTF-8 or a date that is none gives no fact, not an exception`() {
        assertFalse(SignerCerts.isDebug(CertBuilder.badUtf8Name(kp)))
        assertNull(SignerCerts.notAfter(CertBuilder.badTime(kp)))
        assertNotNull(SignerCerts.notAfter(CertBuilder.badUtf8Name(kp)))
    }

    @Test
    fun `APK signed with the debug certificate gives CBM-W001 and DEBUG_SIGNER`() {
        val debug = TestSigner(kp, CertBuilder.selfSigned(kp, "C=US, O=Android, CN=Android Debug"))
        val r = Signing.run(MapArtifactView.apk(Signing.sign(Signing.unsigned(), listOf(debug))))
        assertEquals(listOf(ManifestAnalyzer.W001), r.results.flatMap { it.warnings })
        assertTrue(r.fact.debugSigner)
        assertEquals(listOf(SigningAnalyzer.DEBUG_SIGNER), r.inputCodes())
    }

    @Test
    fun `release signer gives no warning`() {
        val r = Signing.run(MapArtifactView.apk(Signing.sign(Signing.unsigned(), listOf(Signing.rsaA))))
        assertTrue(r.results.all { it.warnings.isEmpty() })
        assertFalse(r.fact.debugSigner)
    }

    @Test
    fun `a signer certificate expired before the as-of date is listed, Android still installs it (M0 F8)`() {
        val old = TestSigner(kp, CertBuilder.selfSigned(kp, "CN=Old Signer", notBefore = Date(946_684_800_000L), notAfter = Date(946_857_600_000L)))
        val r = Signing.run(MapArtifactView.apk(Signing.sign(Signing.unsigned(), listOf(old))))
        assertEquals(listOf(Hashing.sha256Hex(old.der)), r.fact.expiredSigners)
        assertTrue(Signing.run(MapArtifactView.apk(Signing.sign(Signing.unsigned(), listOf(Signing.rsaA)))).fact.expiredSigners.isEmpty())
    }
}
