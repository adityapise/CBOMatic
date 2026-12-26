package dev.cbomatic.analyzers.signing

import dev.cbomatic.api.AlgFlag
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.AnalysisOptions
import dev.cbomatic.api.CertRole
import dev.cbomatic.api.CertificateFound
import dev.cbomatic.api.Hashing
import dev.cbomatic.api.InputFact
import dev.cbomatic.api.KeyKind
import dev.cbomatic.api.PublicKeyFound
import dev.cbomatic.fixtures.android.AabProtoBuilder
import dev.cbomatic.fixtures.android.AppSpec
import dev.cbomatic.fixtures.android.AxmlBuilder
import dev.cbomatic.fixtures.android.FakeContext
import dev.cbomatic.fixtures.android.MapArtifactView
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** §5.4 AAB: the JAR signature is the upload key; PQ signing is not visible in a bundle. */
class AabUploadCertTest {
    private val spec = AppSpec()
    private val aab: ByteArray by lazy {
        val unsigned = AabProtoBuilder.aab(spec, AxmlBuilder.apk(spec).ids).build()
        Signing.sign(unsigned, listOf(Signing.rsaA), v2 = false, v3 = false)
    }

    @Test
    fun `AAB JAR signer is an upload key with the PQ-signing text and no not-PQ-signed fact`() {
        val r = Signing.run(MapArtifactView.aab(aab))

        val cert = r.findings.filterIsInstance<CertificateFound>().single()
        assertEquals(CertRole.UPLOAD_KEY, cert.role)
        assertEquals("rsa", cert.fileExtension)
        assertEquals(KeyKind.UPLOAD_KEY, r.findings.filterIsInstance<PublicKeyFound>().single().keyKind)
        val alg = r.findings.filterIsInstance<AlgorithmUse>().single()
        assertEquals(SigningAnalyzer.SINK_JAR, alg.sinkApi)
        assertTrue(AlgFlag.APK_SIGNING !in alg.flags, "an upload signature is not the APK signing algorithm")

        val facts = r.findings.filterIsInstance<InputFact>().associate { it.code to it.detail }
        assertEquals("PQ signing is a Play App Signing setting, not visible in the bundle.", facts[SigningAnalyzer.AAB_PQ_NOT_VISIBLE])
        assertEquals("app-signing certificate: unobservable (not-in-artefact)", facts[SigningAnalyzer.APP_SIGNING_CERT])
        assertTrue(facts.keys.none { it.startsWith("V1") || it.startsWith("V32") }, facts.keys.toString())

        assertEquals(listOf(Hashing.sha256Hex(Signing.rsaA.der)), r.fact.signerCerts.map { it.sha256 })
        assertTrue(r.fact.signerCerts.all { it.role == CertRole.UPLOAD_KEY })
        assertNull(r.fact.verified)
        assertNull(r.fact.appSigningCertSha256)
    }

    @Test
    fun `a declared app-signing certificate is carried as declared`() {
        val sha = "ab".repeat(32)
        val ctx = FakeContext(knowledge = Signing.knowledge, options = AnalysisOptions(emptyList(), false, false, "unknown", sha))
        val r = Signing.run(MapArtifactView.aab(aab), ctx)
        assertEquals(sha, r.fact.appSigningCertSha256)
        assertEquals("app-signing certificate declared: $sha",
            r.findings.filterIsInstance<InputFact>().single { it.code == SigningAnalyzer.APP_SIGNING_CERT }.detail)
    }
}
