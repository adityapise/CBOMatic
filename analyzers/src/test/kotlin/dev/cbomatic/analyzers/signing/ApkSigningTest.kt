package dev.cbomatic.analyzers.signing

import dev.cbomatic.api.AlgFlag
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.CertRole
import dev.cbomatic.api.CertificateFound
import dev.cbomatic.api.Hashing
import dev.cbomatic.api.KeyKind
import dev.cbomatic.api.PublicKeyFound
import dev.cbomatic.api.SignerCertRef
import dev.cbomatic.fixtures.CertBuilder
import dev.cbomatic.fixtures.android.AppSpec
import dev.cbomatic.fixtures.android.MapArtifactView
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** P13 acceptance: APKs signed by apksig's ApkSigner with generated keys give the right signing facts. */
class ApkSigningTest {
    private fun algorithms(r: SigningRun) = r.findings.filterIsInstance<AlgorithmUse>()
    private fun raw(a: AlgorithmUse) = (a.rawAlgorithm as ArgValue.Const).v
    private fun certs(r: SigningRun) = r.findings.filterIsInstance<CertificateFound>()

    @Test
    fun `v1-only SHA-1 signing gives V1_ONLY, V1_SHA1_ONLY and SHA1withRSA from the RSA block`() {
        // minSdk 17 makes apksig use SHA-1 digests in v1; targetSdk 29 because API 30+ targets need a v2 signature.
        val apk = Signing.sign(Signing.unsigned(AppSpec(minSdk = 17, targetSdk = 29)), listOf(Signing.rsaA), v2 = false, v3 = false, minSdk = 17)
        val r = Signing.run(MapArtifactView.apk(apk))

        assertEquals(listOf("V1_ONLY", "V1_SHA1_ONLY"), r.inputCodes().sorted())
        assertTrue(r.fact.v1Only && r.fact.v1Sha1Only)
        assertEquals(true, r.fact.verified)
        val cert = certs(r).single()
        assertEquals(CertRole.APK_SIGNER, cert.role)
        assertEquals("rsa", cert.fileExtension)
        assertTrue(cert.loc.file.startsWith("META-INF/") && cert.loc.file.endsWith(".RSA"), cert.loc.file)
        val alg = algorithms(r).single()
        assertEquals("SHA1withRSA", raw(alg))
        assertEquals(listOf(AlgFlag.APK_SIGNING), alg.flags)
        assertEquals("2048", (alg.params.getValue("keySize") as ArgValue.Const).v)
        assertEquals(listOf(SignerCertRef(Hashing.sha256Hex(Signing.rsaA.der), CertRole.APK_SIGNER)), r.fact.signerCerts)
    }

    @Test
    fun `v2 and v3 signing gives both scheme signers, the block algorithm and no v1-only fact`() {
        val apk = Signing.sign(Signing.unsigned(), listOf(Signing.rsaA))
        val r = Signing.run(MapArtifactView.apk(apk))

        assertFalse(r.fact.v1Only)
        assertEquals(true, r.fact.verified)
        assertTrue(r.inputCodes().none { it.startsWith("V1") || it == SigningAnalyzer.UNKNOWN_BLOCK }, r.inputCodes().toString())
        val schemes = r.fact.signers.map { it.scheme }.toSet()
        assertEquals(setOf("v1", "v2", "v3"), schemes)
        val v3 = r.fact.signers.single { it.scheme == "v3" }
        assertEquals(24, v3.minSdk)
        val blockAlgs = algorithms(r).filter { it.sinkApi != "apk-signature-scheme-v1" }
        assertTrue(blockAlgs.isNotEmpty() && blockAlgs.all { raw(it) == "SHA256withRSA" && it.loc.file == SigningAnalyzer.BLOCK_FILE }, blockAlgs.toString())
        assertTrue(r.findings.filterIsInstance<PublicKeyFound>().all { it.keyKind == KeyKind.SIGNING_KEY })
        // The certificate in the block has no file extension (§8.3 [F6]).
        assertTrue(certs(r).filter { it.loc.file == SigningAnalyzer.BLOCK_FILE }.all { it.fileExtension == null })
        assertEquals(setOf(Hashing.sha256Hex(Signing.rsaA.der)), r.fact.signerCerts.map { it.sha256 }.toSet())
    }

    @Test
    fun `v3_1 rotation reports the old and new signer per SDK range and every lineage key`() {
        val old = Signing.rsaA
        val new = Signing.rsaB
        val apk = Signing.sign(Signing.unsigned(), listOf(old, new), lineage = Signing.lineage(old, new), rotationMinSdk = 33)
        val r = Signing.run(MapArtifactView.apk(apk))

        val oldSha = Hashing.sha256Hex(old.der)
        val newSha = Hashing.sha256Hex(new.der)
        val v31 = r.fact.signers.single { it.scheme == "v3.1" }
        assertEquals(newSha, v31.certSha256)
        assertEquals(33, v31.minSdk)
        val v3 = r.fact.signers.single { it.scheme == "v3" }
        assertEquals(oldSha, v3.certSha256)
        // Both keys are signer certificates (historical lineage key included), each once in provenance.
        assertEquals(listOf(oldSha, newSha).sorted(), r.fact.signerCerts.map { it.sha256 })
        val lineageCerts = certs(r).filter { it.loc.symbol.orEmpty().contains("lineage") }
        assertEquals(setOf(oldSha, newSha), lineageCerts.map { Hashing.sha256Hex(Base64.getDecoder().decode(it.derBase64)) }.toSet())
        assertEquals(true, r.fact.verified)
    }

    @Test
    fun `DSA signer gives a DSA APK signing algorithm with the APK_SIGNING flag`() {
        val dsa = TestSigner.of(CertBuilder.dsa(2048), "CN=DSA Signer")
        val apk = Signing.sign(Signing.unsigned(), listOf(dsa), v3 = false)
        val r = Signing.run(MapArtifactView.apk(apk))

        val algs = algorithms(r)
        assertTrue(algs.isNotEmpty() && algs.all { raw(it).endsWith("withDSA") && AlgFlag.APK_SIGNING in it.flags }, algs.map(::raw).toString())
        assertTrue(algs.any { raw(it) == "SHA256withDSA" && it.loc.file == SigningAnalyzer.BLOCK_FILE })
        assertEquals("dsa", certs(r).single { it.loc.file.startsWith("META-INF/") }.fileExtension)
    }

    @Test
    fun `every inner APK of an apks set is its own unit`() {
        val apk = Signing.sign(Signing.unsigned(), listOf(Signing.rsaA))
        val view = MapArtifactView.apks(mapOf("splits/base-master.apk" to apk, "splits/base-arm64_v8a.apk" to apk))
        val r = Signing.run(view)
        assertEquals(listOf("splits/base-arm64_v8a.apk", "splits/base-master.apk"), r.facts.map { it.container }.sorted())
        assertTrue(certs(r).any { it.loc.file == "splits/base-master.apk!/APK Signing Block" })
    }
}
