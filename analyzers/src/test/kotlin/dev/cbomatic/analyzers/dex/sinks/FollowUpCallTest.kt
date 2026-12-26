package dev.cbomatic.analyzers.dex.sinks

import dev.cbomatic.analyzers.dex.DexIndexer
import dev.cbomatic.analyzers.dex.sinks.Ir.Companion.S
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.KeyTemplateFound
import dev.cbomatic.fixtures.android.DexBuilder
import dev.cbomatic.fixtures.android.FakeContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** §5.1.2 follow-up calls on the same object in the same method, from fake IR and from real bytecode. */
class FollowUpCallTest {
    private fun findings(body: String, registers: Int = 6) =
        DexIndexer.build(DexBuilder.dex(DexBuilder.cls("Lcom/bank/K;", body = body, registers = registers)), "classes.dex").let { idx ->
            SinkRules(FakeContext.BUNDLED_THRESHOLDS.android, Attribution.of(idx)).findings(idx.callSites)
        }

    @Test
    fun `EC getInstance plus initialize(ECGenParameterSpec(secp256r1)) is one finding with the curve`() {
        val ir = Ir()
        val spec = ir.new(SinkTable.EC_GEN_SPEC, "($S)V", ir.c("secp256r1"))
        val g = ir.static(SinkTable.KPG, "getInstance", "($S)${SinkTable.KPG}", ir.c("EC"))
        ir.call(g, SinkTable.KPG, "initialize", "(Ljava/security/spec/AlgorithmParameterSpec;)V", ir.rt, origins = listOf(spec))
        ir.call(g, SinkTable.KPG, "generateKeyPair", "()Ljava/security/KeyPair;")
        val f = ir.alg()
        assertEquals(ir.c("secp256r1") to ir.c("keygen"), f.params["curve"] to f.params["functions"])
    }

    @Test
    fun `the same link from real bytecode - curve present, one finding`() {
        val f = findings(
            """
            const-string v0, "EC"
            invoke-static {v0}, Ljava/security/KeyPairGenerator;->getInstance(Ljava/lang/String;)Ljava/security/KeyPairGenerator;
            move-result-object v1
            new-instance v2, Ljava/security/spec/ECGenParameterSpec;
            const-string v3, "secp256r1"
            invoke-direct {v2, v3}, Ljava/security/spec/ECGenParameterSpec;-><init>(Ljava/lang/String;)V
            invoke-virtual {v1, v2}, Ljava/security/KeyPairGenerator;->initialize(Ljava/security/spec/AlgorithmParameterSpec;)V
            return-void
            """,
        )
        val a = f.single() as AlgorithmUse
        assertEquals("KeyPairGenerator.getInstance", a.sinkApi)
        assertTrue("curve" in a.params, "linked through registers; the value itself is P07's")
    }

    @Test
    fun `a register overwritten between calls breaks the link`() {
        val f = findings(
            """
            const-string v0, "AES/CBC/PKCS5Padding"
            invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
            move-result-object v1
            const/4 v1, 0x0
            const/4 v2, 0x1
            invoke-virtual {v1, v2, v3}, Ljavax/crypto/Cipher;->init(ILjava/security/Key;)V
            return-void
            """,
        )
        assertEquals(null, (f.single() as AlgorithmUse).params["functions"])
    }

    @Test
    fun `move-object keeps the link and Cipher init modes become functions`() {
        val ir = Ir()
        val c = ir.static(SinkTable.CIPHER, "getInstance", "($S)${SinkTable.CIPHER}", ir.c("AES/GCM/NoPadding"))
        ir.call(c, SinkTable.CIPHER, "init", "(ILjava/security/Key;)V", ir.c("2"), ir.rt)
        ir.call(c, SinkTable.CIPHER, "init", "(ILjava/security/Key;)V", ir.c("1"), ir.rt)
        assertEquals(ir.c("decrypt,encrypt"), ir.alg().params["functions"])
        val sites = DexIndexer.build(
            DexBuilder.dex(
                DexBuilder.cls(
                    "Lcom/bank/K;", registers = 6,
                    body = """
                    const-string v0, "AES/GCM/NoPadding"
                    invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
                    move-result-object v1
                    move-object v4, v1
                    const/4 v2, 0x1
                    invoke-virtual {v4, v2, v3}, Ljavax/crypto/Cipher;->init(ILjava/security/Key;)V
                    return-void
                    """,
                ),
            ),
            "classes.dex",
        ).callSites
        assertEquals(listOf(sites[0].instructionIndex, null, null), sites[1].argOrigins, "init's receiver is linked through move-object")
    }

    @Test
    fun `Keystore template - setKeySize is observed, the generator gives the algorithm`() {
        val ir = Ir()
        val b = ir.new(SinkTable.KGPS_BUILDER, "(${S}I)V", ir.c("k"), ir.c("3"))
        val b2 = ir.call(b, SinkTable.KGPS_BUILDER, "setKeySize", "(I)${SinkTable.KGPS_BUILDER}", ir.c("3072"))
        val spec = ir.call(b2, SinkTable.KGPS_BUILDER, "build", "()Landroid/security/keystore/KeyGenParameterSpec;")
        val g = ir.static(SinkTable.KPG, "getInstance", "($S$S)${SinkTable.KPG}", ir.c("RSA"), ir.c("AndroidKeyStore"))
        ir.call(g, SinkTable.KPG, "initialize", "(Ljava/security/spec/AlgorithmParameterSpec;)V", ir.rt, origins = listOf(spec))
        val all = ir.run()
        val t = all.filterIsInstance<KeyTemplateFound>().single()
        assertEquals(Triple("RSA", 3072, "observed"), Triple(t.algorithm, t.props.size, t.props.sizeSource))
        val a = all.filterIsInstance<AlgorithmUse>().single()
        assertEquals(ArgValue.Const("3072") to ArgValue.Const("observed"), a.params["keySize"] to a.params["keySizeSource"])
    }

    @Test
    fun `calls on another object in the same method are not merged`() {
        val ir = Ir()
        val a = ir.static(SinkTable.MAC, "getInstance", "($S)${SinkTable.MAC}", ir.c("HmacSHA256"))
        val b = ir.static(SinkTable.MAC, "getInstance", "($S)${SinkTable.MAC}", ir.c("HmacSHA1"))
        ir.call(b, SinkTable.MAC, "init", "(Ljava/security/Key;)V", ir.rt)
        val f = ir.run().filterIsInstance<AlgorithmUse>()
        assertEquals(listOf(null, ir.c("tag")), f.map { it.params["functions"] })
        assertEquals(a + 1, b)
    }
}
