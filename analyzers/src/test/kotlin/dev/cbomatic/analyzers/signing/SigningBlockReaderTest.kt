package dev.cbomatic.analyzers.signing

import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.CertificateFound
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.InputFact
import dev.cbomatic.fixtures.CertBuilder
import dev.cbomatic.fixtures.SigningBlockBuilder as B
import dev.cbomatic.fixtures.android.MapArtifactView
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Own APK Signing Block reader (§5.4): pairs, signer lists, v3.2 facts, hostile bytes. */
class SigningBlockReaderTest {
    private val rsa = Signing.rsaA
    private val rsaSpki = rsa.kp.public.encoded

    private fun raw(b: ByteArray) = RawInput(b.size.toLong()) { pos, dst, off, len ->
        if (pos >= b.size) -1 else minOf(len.toLong(), b.size - pos).toInt().also { System.arraycopy(b, pos.toInt(), dst, off, it) }
    }

    private fun apkWith(vararg pairs: Pair<Int, ByteArray>): ByteArray = B.insert(Signing.unsigned(), B.block(pairs.toList()))

    private fun v2(): Pair<Int, ByteArray> = B.V2 to B.schemeValue(listOf(B.signer(listOf(rsa.der), rsaSpki, listOf(B.RSA_PKCS1_SHA256))))

    @Test
    fun `reader lists every pair with id and size in file order`() {
        val apk = apkWith(v2(), B.VERITY_PADDING to ByteArray(100), 0x12345678 to ByteArray(7))
        val block = checkNotNull(SigningBlockReader.read(raw(apk), 1L shl 20))
        assertEquals(listOf("0x7109871a", "0x42726577", "0x12345678"), block.pairs.map { it.hexId })
        assertEquals(listOf(100, 7), block.pairs.drop(1).map { it.size })
        val signer = SigningBlockReader.signers(Scheme.V2, block.pairs[0].value).single()
        assertEquals(listOf(0x0103), signer.signatureAlgorithms)
        assertTrue(signer.certificates.single().contentEquals(rsa.der))
        assertNull(signer.minSdk)
    }

    @Test
    fun `an APK without the magic has no block`() {
        assertNull(SigningBlockReader.read(raw(Signing.unsigned()), 1L shl 20))
    }

    @Test
    fun `a block above the size cap is refused before it is read`() {
        val apk = apkWith(B.VERITY_PADDING to ByteArray(5000))
        assertEquals(SigningBlockReader.TOO_LARGE, assertFailsWith<SigningBlockException> { SigningBlockReader.read(raw(apk), 4096) }.code)
    }

    @Test
    fun `random bytes in the signing-block area give a clean diagnostic and never throw`() {
        val base = Signing.unsigned()
        val codes = mutableSetOf<String>()
        repeat(200) { seed ->
            val rnd = Random(seed)
            val junk = rnd.nextBytes(rnd.nextInt(0, 300))
            // Keep the footer magic (so the block is looked at); sizes are random or consistent.
            val size = if (seed % 2 == 0) (junk.size + 24).toLong() else rnd.nextLong(0, 1L shl 40)
            val area = B.cat(B.u64(size), junk, B.u64(size), B.MAGIC)
            val r = Signing.run(MapArtifactView.apk(B.insert(base, area)))
            val d = r.results.flatMap { it.diagnostics }
            assertTrue(d.all { it.status == DiagnosticStatus.FAILED && it.code.startsWith("SIGNING-") }, d.toString())
            codes += d.map { it.code }
        }
        assertTrue(SigningBlockReader.MALFORMED in codes, codes.toString())
    }

    @Test
    fun `truncated signer gives SIGNING-SIGNER-MALFORMED, other pairs are still listed`() {
        val bad = B.V2 to B.schemeValue(listOf(B.signer(listOf(rsa.der), rsaSpki, listOf(0x0103)).copyOf(40)))
        val r = Signing.run(MapArtifactView.apk(apkWith(bad, 0x0badf00d to ByteArray(3))))
        assertEquals(listOf(SigningBlockReader.SIGNER_MALFORMED), r.results.flatMap { it.diagnostics }.map { it.code })
        assertEquals(listOf("0x7109871a", "0x0badf00d"), r.fact.blocks.map { it.id })
        assertTrue(SigningAnalyzer.UNKNOWN_BLOCK in r.inputCodes())
    }

    @Test
    fun `v3_2 hybrid pair - one ML-DSA and one classical signer of the same range`() {
        val pq = CertBuilder.mlDsa65()
        val pqCert = CertBuilder.mlDsaSelfSigned(pq)
        val v32 = B.V32 to B.schemeValue(listOf(
            B.signer(listOf(pqCert), pq.public.encoded, listOf(B.ML_DSA), 37, Int.MAX_VALUE),
            B.signer(listOf(rsa.der), rsaSpki, listOf(B.RSA_PKCS1_SHA256), 37, Int.MAX_VALUE),
        ))
        val v3 = B.V3 to B.schemeValue(listOf(B.signer(listOf(rsa.der), rsaSpki, listOf(B.RSA_PKCS1_SHA256), 24, 36,
            listOf(B.HYBRID_MIN_SDK to B.intValue(37)))))
        val r = Signing.run(MapArtifactView.apk(apkWith(v3, v32)))

        assertTrue(r.fact.v32Present && r.fact.v32HybridPair && !r.fact.v32Stripped)
        assertEquals(listOf("V32_HYBRID_PAIR", "V32_PRESENT"), r.inputCodes().sorted())
        val mlDsa = r.findings.filterIsInstance<AlgorithmUse>().single { (it.rawAlgorithm as ArgValue.Const).v == "ML-DSA" }
        assertEquals("ML-DSA-65", (mlDsa.params.getValue("paramSet") as ArgValue.Const).v)
        assertEquals("apk-signature-scheme-v3.2", mlDsa.sinkApi)
        assertTrue(r.results.flatMap { it.coverageSignals }.isEmpty())
        // apksig 9.5.3 does not know v3.2; filler signatures fail its check, which is only logged.
        assertEquals(false, r.fact.verified)
    }

    @Test
    fun `v3_2 range mismatch - ANOMALOUS-INPUT and no hybrid claim`() {
        val pq = CertBuilder.mlDsa65()
        val v32 = B.V32 to B.schemeValue(listOf(
            B.signer(listOf(CertBuilder.mlDsaSelfSigned(pq)), pq.public.encoded, listOf(B.ML_DSA), 37, Int.MAX_VALUE),
            B.signer(listOf(rsa.der), rsaSpki, listOf(B.RSA_PKCS1_SHA256), 36, Int.MAX_VALUE),
        ))
        val r = Signing.run(MapArtifactView.apk(apkWith(v32)))
        assertTrue(r.fact.v32Present && !r.fact.v32HybridPair)
        assertEquals(listOf("V32_PRESENT"), r.inputCodes())
        val s = r.results.flatMap { it.coverageSignals }.single()
        assertEquals(SigningAnalyzer.ANOMALOUS, s.code)
        assertEquals(CoverageLevel.REDUCED, s.affects)
    }

    @Test
    fun `v3_1 signer with the hybrid min-SDK attribute and no v3_2 block is stripped`() {
        val v31 = B.V31 to B.schemeValue(listOf(B.signer(listOf(rsa.der), rsaSpki, listOf(B.RSA_PKCS1_SHA256), 33, Int.MAX_VALUE,
            listOf(B.HYBRID_MIN_SDK to B.intValue(37), B.HYBRID_MAX_SDK to B.intValue(40)))))
        val r = Signing.run(MapArtifactView.apk(apkWith(v31)))
        assertTrue(r.fact.v32Stripped && !r.fact.v32Present)
        val f = r.findings.filterIsInstance<InputFact>().single { it.code == SigningAnalyzer.V32_STRIPPED }
        assertTrue("SDK 37 to 40" in f.detail, f.detail)
    }

    @Test
    fun `v3_1 signer without hybrid attributes is not stripped`() {
        val v31 = B.V31 to B.schemeValue(listOf(B.signer(listOf(rsa.der), rsaSpki, listOf(B.RSA_PKCS1_SHA256), 33, Int.MAX_VALUE)))
        val r = Signing.run(MapArtifactView.apk(apkWith(v31)))
        assertTrue(!r.fact.v32Stripped && r.inputCodes().isEmpty(), r.inputCodes().toString())
        assertEquals(1, r.findings.filterIsInstance<CertificateFound>().size)
    }
}
