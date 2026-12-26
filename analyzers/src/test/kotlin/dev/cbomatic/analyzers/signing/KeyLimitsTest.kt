package dev.cbomatic.analyzers.signing

import dev.cbomatic.api.CertificateFound
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.fixtures.CertBuilder
import dev.cbomatic.fixtures.SigningBlockBuilder as B
import dev.cbomatic.fixtures.android.FakeContext
import dev.cbomatic.fixtures.android.MapArtifactView
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** §4.7 key limits: refused keys never reach apksig or any signature verification. */
class KeyLimitsTest {
    private val limits = FakeContext.DEFAULT_LIMITS
    private val issuer = Signing.rsaA.kp.private
    private val nodes = 20_000L

    @Test
    fun `64k-bit RSA signer certificate is an unsupported key`() {
        val der = CertBuilder.cert(CertBuilder.hugeRsaSpki(), "CN=Huge", issuer, "SHA256withRSA")
        val c = assertIs<KeyCheck.Unsupported>(KeyLimits.checkCertificate(der, limits, nodes))
        assertEquals("unsupported key: RSA modulus 65536 bits > 16384", c.reason)
    }

    @Test
    fun `explicit-parameter EC key is an unsupported key`() {
        val der = CertBuilder.cert(CertBuilder.explicitEcSpki(), "CN=Explicit", issuer, "SHA256withRSA")
        assertEquals(KeyCheck.Unsupported("unsupported key: EC key with explicit parameters"), KeyLimits.checkCertificate(der, limits, nodes))
    }

    @Test
    fun `RSA exponent above 2^32 is an unsupported key`() {
        assertIs<KeyCheck.Unsupported>(KeyLimits.checkSpki(CertBuilder.bigExponentRsaSpki(), limits))
    }

    @Test
    fun `too many extensions and oversized certificates are refused`() {
        val many = CertBuilder.withExtensions(Signing.rsaA.kp, 5)
        assertIs<KeyCheck.Unsupported>(KeyLimits.checkCertificate(many, limits.copy(maxCertExtensions = 4), nodes))
        assertIs<KeyCheck.Ok>(KeyLimits.checkCertificate(many, limits, nodes))
        assertIs<KeyCheck.Unsupported>(KeyLimits.checkCertificate(Signing.rsaA.der, limits.copy(maxCertBytes = 100), nodes))
    }

    @Test
    fun `named-curve EC, RSA-2048 and ML-DSA keys pass with their size or parameter set`() {
        assertEquals(KeyCheck.Ok("RSA", 2048, null), KeyLimits.checkCertificate(Signing.rsaA.der, limits, nodes))
        assertEquals(KeyCheck.Ok("EC", 256, "secp256r1"), KeyLimits.checkCertificate(CertBuilder.selfSigned(CertBuilder.ec()), limits, nodes))
        val pq = CertBuilder.mlDsa65()
        assertEquals(KeyCheck.Ok("ML-DSA-65", null, null), KeyLimits.checkCertificate(CertBuilder.mlDsaSelfSigned(pq), limits, nodes))
    }

    @Test
    fun `an APK whose signer key is refused is not verified and the certificate is not reported`() {
        listOf(CertBuilder.hugeRsaSpki(), CertBuilder.explicitEcSpki()).forEach { spki ->
            val der = CertBuilder.cert(spki, "CN=Hostile", issuer, "SHA256withRSA")
            val v2 = B.V2 to B.schemeValue(listOf(B.signer(listOf(der), spki.encoded, listOf(B.RSA_PKCS1_SHA256))))
            val r = Signing.run(MapArtifactView.apk(B.insert(Signing.unsigned(), B.block(listOf(v2)))))

            val d = r.results.flatMap { it.diagnostics }.single()
            assertEquals(SigningAnalyzer.KEY_UNSUPPORTED, d.code)
            assertEquals(DiagnosticStatus.SKIPPED, d.status)
            assertTrue(r.fact.keyUnsupported)
            assertNull(r.fact.verified, "apksig must not run")
            assertTrue(r.ctx.logged.none { it.startsWith(ApkVerify.NOT_VERIFIED) })
            assertTrue(r.findings.filterIsInstance<CertificateFound>().isEmpty())
        }
    }
}
