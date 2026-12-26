package dev.cbomatic.analyzers.dex.sinks

import dev.cbomatic.analyzers.dex.DexIndexer
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.RawFinding
import dev.cbomatic.fixtures.android.DexBuilder
import dev.cbomatic.fixtures.android.FakeContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** FIX06: the DEX-side precision fixes from the TRI01 verdicts (TRI01-3, TRI01-6), on real DEX with constant tracking. */
class Tri01PrecisionTest {
    private fun run(body: String, params: String = "Ljava/lang/String;[B", registers: Int = 8): List<RawFinding> {
        val dex = DexBuilder.dex(
            """
            .class public Lcom/bank/Crypto;
            .super Ljava/lang/Object;
            .method public static m($params)V
                .registers $registers
                ${body.trimIndent().lines().joinToString("\n                ")}
                return-void
            .end method
            """,
        )
        val idx = DexIndexer.build(dex, "classes.dex")
        return SinkRules(FakeContext.BUNDLED_THRESHOLDS.android, Attribution.of(idx)).findings(idx.callSites)
    }

    private val gcmSpec = """
        new-instance v0, Ljavax/crypto/spec/GCMParameterSpec;
        const/16 v1, 0x80
        invoke-direct {v0, v1, p1}, Ljavax/crypto/spec/GCMParameterSpec;-><init>(I[B)V
        invoke-static {p0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
    """

    private fun gcm(findings: List<RawFinding>) = findings.filterIsInstance<AlgorithmUse>().single { it.sinkApi == "GCMParameterSpec" }

    @Test
    fun `TRI01-3 probe - a GCMParameterSpec with a Cipher name from a parameter stays the mode GCM with the cipher unknown`() {
        val g = gcm(run(gcmSpec))
        assertEquals(ArgValue.Const("GCM") to ArgValue.Const("128"), g.rawAlgorithm to g.params["tagLen"])
        assertNull(g.params["cipher"])
    }

    @Test
    fun `TRI01-3 - an AES key in the same method makes the standalone GCM spec AES`() {
        val f = run(
            gcmSpec + """
            new-instance v2, Ljavax/crypto/spec/SecretKeySpec;
            const-string v3, "AES"
            invoke-direct {v2, p1, v3}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V
            """,
        )
        assertEquals(ArgValue.Const("AES"), gcm(f).params["cipher"])
    }

    private fun keyStoreLoad(stream: String) = """
        const-string v0, "BKS"
        invoke-static {v0}, Ljava/security/KeyStore;->getInstance(Ljava/lang/String;)Ljava/security/KeyStore;
        move-result-object v1
        $stream
        const/4 v3, 0x0
        new-array v3, v3, [C
        invoke-virtual {v1, v2, v3}, Ljava/security/KeyStore;->load(Ljava/io/InputStream;[C)V
    """

    @Test
    fun `TRI01-6 - KeyStore load with a null stream records no constant password, a real stream does`() {
        val empty = run(keyStoreLoad("const/4 v2, 0x0")).filterIsInstance<AlgorithmUse>().single()
        assertNull(empty.params["password"], "load(null, ..) makes an empty store in memory")
        val file = run(keyStoreLoad("move-object v2, p2"), params = "Ljava/lang/String;[BLjava/io/InputStream;").filterIsInstance<AlgorithmUse>().single()
        assertTrue(file.params["password"] is ArgValue.Secret, "a stream that is not known to be null")
    }

    @Test
    fun `TRI01-6 - a KeyStore load without getInstance in the method follows the same rule`() {
        fun body(stream: String) = """
            $stream
            const/4 v3, 0x0
            new-array v3, v3, [C
            invoke-virtual {p2, v2, v3}, Ljava/security/KeyStore;->load(Ljava/io/InputStream;[C)V
        """
        val params = "Ljava/lang/String;[BLjava/security/KeyStore;Ljava/io/InputStream;"
        assertEquals(emptyList(), run(body("const/4 v2, 0x0"), params).filterIsInstance<AlgorithmUse>())
        assertEquals(listOf("KeyStore.load"), run(body("move-object v2, p3"), params).filterIsInstance<AlgorithmUse>().map { it.sinkApi })
    }
}
