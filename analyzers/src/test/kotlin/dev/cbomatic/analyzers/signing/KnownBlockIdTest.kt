package dev.cbomatic.analyzers.signing

import dev.cbomatic.api.InputFact
import dev.cbomatic.fixtures.SigningBlockBuilder as B
import dev.cbomatic.fixtures.android.MapArtifactView
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** `signing-blocks.yaml` (A.16, M0-06) drives what is reported: known non-signature blocks never are. */
class KnownBlockIdTest {
    private val rsa = Signing.rsaA
    private fun v2(): Pair<Int, ByteArray> = B.V2 to B.schemeValue(listOf(B.signer(listOf(rsa.der), rsa.kp.public.encoded, listOf(B.RSA_PKCS1_SHA256))))
    private fun run(vararg pairs: Pair<Int, ByteArray>) = Signing.run(MapArtifactView.apk(B.insert(Signing.unsigned(), B.block(pairs.toList()))))

    @Test
    fun `scheme ids in code match the knowledge file`() {
        val blocks = Signing.knowledge.signingBlocks.blocks.associateBy { it.id }
        Scheme.entries.forEach { s -> assertEquals("signature", blocks.getValue(SigningBlockReader.hex(s.blockId)).kind, s.name) }
        val attrs = Signing.knowledge.signingBlocks.v3Attributes.map { it.id }
        assertEquals(listOf(SigningBlockReader.HYBRID_MIN_SDK_ATTR_ID, SigningBlockReader.HYBRID_MAX_SDK_ATTR_ID).map(SigningBlockReader::hex), attrs)
        assertTrue(SigningAlgorithms.isMlDsa(0x0501, Signing.knowledge.signingBlocks.signatureAlgorithms))
    }

    @Test
    fun `verity padding, dependency info and source stamp are listed by name but nothing is reported`() {
        val r = run(v2(), B.VERITY_PADDING to ByteArray(2048), B.DEPENDENCY_INFO to ByteArray(300), B.SOURCE_STAMP_V2 to ByteArray(50))
        assertTrue(r.findings.filterIsInstance<InputFact>().isEmpty(), r.inputCodes().toString())
        assertTrue(r.results.all { it.diagnostics.isEmpty() && it.coverageSignals.isEmpty() })
        val listed = r.fact.blocks.associate { it.id to it.kind }
        assertEquals(mapOf("0x7109871a" to "signature", "0x42726577" to "non-signature", "0x504b4453" to "non-signature", "0x6dff800d" to "non-signature"), listed)
        assertEquals("Build dependency metadata (AGP), encrypted for Google Play", r.fact.blocks.single { it.id == "0x504b4453" }.name)
    }

    @Test
    fun `an unknown id gives INFO with id and size`() {
        val r = run(v2(), 0x2146444e to ByteArray(1234))
        val f = r.findings.filterIsInstance<InputFact>().single()
        assertEquals(SigningAnalyzer.UNKNOWN_BLOCK, f.code)
        assertEquals("unknown signing block 0x2146444e, 1234 bytes", f.detail)
        assertEquals(SigningAnalyzer.BLOCK_FILE, f.loc.file)
    }

    @Test
    fun `a v3_2-like block under another id is unknown, not v3_2`() {
        val v32Shape = B.schemeValue(listOf(B.signer(listOf(rsa.der), rsa.kp.public.encoded, listOf(B.ML_DSA), 37, Int.MAX_VALUE)))
        val r = run(v2(), 0x70e1c89e to v32Shape)
        assertEquals(listOf(SigningAnalyzer.UNKNOWN_BLOCK), r.inputCodes())
        assertTrue(!r.fact.v32Present && !r.fact.v32HybridPair)
        assertTrue(r.fact.signers.none { it.scheme == "v3.2" })
    }
}
