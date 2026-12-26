package dev.cbomatic.analyzers.signing

import com.android.apksig.ApkSigner
import com.android.apksig.KeyConfig
import com.android.apksig.SigningCertificateLineage
import com.android.apksig.util.DataSinks
import com.android.apksig.util.DataSources
import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.InputFact
import dev.cbomatic.api.Limits
import dev.cbomatic.api.RawFinding
import dev.cbomatic.engine.knowledge.KnowledgeLoader
import dev.cbomatic.fixtures.CertBuilder
import dev.cbomatic.fixtures.android.AppSpec
import dev.cbomatic.fixtures.android.AxmlBuilder
import dev.cbomatic.fixtures.android.FakeContext
import java.nio.ByteBuffer
import java.security.KeyPair
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/** A key pair with its self-signed certificate. */
class TestSigner(val kp: KeyPair, val der: ByteArray) {
    val cert: X509Certificate = CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate

    companion object {
        fun of(kp: KeyPair, subject: String = "CN=Test Signer, O=Example"): TestSigner = TestSigner(kp, CertBuilder.selfSigned(kp, subject))
    }
}

/** One run of [SigningAnalyzer] over a view, with its context. */
class SigningRun(val results: List<AnalyzerResult>, val ctx: FakeContext) {
    val findings: List<RawFinding> get() = results.flatMap { it.findings }
    val facts: List<SigningFacts> get() = ctx.facts(SigningAnalyzer.SIGNING_FACTS)
    val fact: SigningFacts get() = facts.single()
    fun inputCodes(): List<String> = findings.filterIsInstance<InputFact>().map { it.code }
}

object Signing {
    val knowledge = KnowledgeLoader.bundled()

    /** Shared signers: key generation is slow. */
    val rsaA: TestSigner by lazy { TestSigner.of(CertBuilder.rsa(), "CN=Signer A, O=Example") }
    val rsaB: TestSigner by lazy { TestSigner.of(CertBuilder.rsa(), "CN=Signer B, O=Example") }

    fun ctx(limits: Limits = FakeContext.DEFAULT_LIMITS): FakeContext = FakeContext(limits = limits, knowledge = knowledge)

    fun unsigned(spec: AppSpec = AppSpec()): ByteArray = AxmlBuilder.apk(spec).zip.build()

    /** Signs [apk] with apksig's ApkSigner in memory. */
    fun sign(
        apk: ByteArray,
        signers: List<TestSigner>,
        v1: Boolean = true,
        v2: Boolean = true,
        v3: Boolean = true,
        minSdk: Int = 24,
        lineage: SigningCertificateLineage? = null,
        rotationMinSdk: Int? = null,
    ): ByteArray {
        val configs = signers.mapIndexed { i, s -> ApkSigner.SignerConfig.Builder("signer$i", KeyConfig.Jca(s.kp.private), listOf(s.cert)).build() }
        val sink = DataSinks.newInMemoryDataSink()
        val b = ApkSigner.Builder(configs)
            .setInputApk(DataSources.asDataSource(ByteBuffer.wrap(apk)))
            .setOutputApk(sink)
            .setMinSdkVersion(minSdk)
            .setV1SigningEnabled(v1)
            .setV2SigningEnabled(v2)
            .setV3SigningEnabled(v3)
            .setV4SigningEnabled(false)
        lineage?.let { b.setSigningCertificateLineage(it) }
        rotationMinSdk?.let { b.setMinSdkVersionForRotation(it) }
        b.build().sign()
        val out = ByteBuffer.allocate(sink.size().toInt())
        sink.copyTo(0, sink.size().toInt(), out)
        return out.array()
    }

    fun lineage(old: TestSigner, new: TestSigner): SigningCertificateLineage = SigningCertificateLineage.Builder(
        SigningCertificateLineage.SignerConfig.Builder(KeyConfig.Jca(old.kp.private), old.cert).build(),
        SigningCertificateLineage.SignerConfig.Builder(KeyConfig.Jca(new.kp.private), new.cert).build(),
    ).build()

    fun run(view: ArtifactView, ctx: FakeContext = ctx()): SigningRun = SigningRun(ctx.run(SigningAnalyzer(), view), ctx)
}
