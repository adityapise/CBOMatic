package dev.cbomatic.analyzers.dex

import dev.cbomatic.analyzers.dex.Track.NEW_SKS
import dev.cbomatic.analyzers.dex.Track.SKS
import dev.cbomatic.analyzers.dex.Track.arg
import dev.cbomatic.analyzers.dex.Track.c
import dev.cbomatic.analyzers.dex.Track.findings
import dev.cbomatic.analyzers.dex.Track.sites
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.SecretKeyFound
import dev.cbomatic.fixtures.android.DexBuilder
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** FIX04: the two scanner bugs of docs/validation/calibration-v0.1.md (points 1 and 2), each on a minimal DEX. */
class CalibrationBugsTest {
    private val sslSocket = "Ljavax/net/ssl/SSLSocket;"

    // ---- point 1: a String[] with a non-string element; one failing method must not lose the DEX file ----

    @Test
    fun `a null element in a String array makes the value runtime and the file is still indexed`() {
        val s = sites(
            """
            const-string v0, "TLSv1.2"
            const/4 v1, 0x0
            filled-new-array {v0, v1}, [Ljava/lang/String;
            move-result-object v2
            invoke-virtual {v3, v2}, $sslSocket->setEnabledProtocols([Ljava/lang/String;)V
            return-void
            """,
        )
        assertEquals(ArgValue.Runtime, arg(s, sslSocket, "setEnabledProtocols", 1))
    }

    @Test
    fun `a number stored into a String array by aput is runtime, not a crash`() {
        val s = sites(
            """
            const/4 v0, 0x1
            new-array v2, v0, [Ljava/lang/String;
            const/4 v4, 0x0
            const/4 v5, 0x7
            aput-object v5, v2, v4
            invoke-virtual {v3, v2}, $sslSocket->setEnabledProtocols([Ljava/lang/String;)V
            return-void
            """,
        )
        assertEquals(ArgValue.Runtime, arg(s, sslSocket, "setEnabledProtocols", 1))
    }

    @Test
    fun `an unexpected exception in one method keeps the file, that method stays runtime, the others resolve`() {
        val broken = DexBuilder.cls(
            "Lcom/bank/Broken;",
            body = "const-string v0, \"AES/GCM/NoPadding\"\n${Track.GET_CIPHER}\nreturn-void",
        )
        val fine = DexBuilder.cls(
            "Lcom/bank/Fine;",
            body = "const-string v0, \"AES/CBC/PKCS5Padding\"\n${Track.GET_CIPHER}\nreturn-void",
        )
        val failed = mutableListOf<String>()
        var calls = 0
        val index = DexIndexer.build(DexBuilder.dex(broken, fine), "classes2.dex", Long.MAX_VALUE, {}, emptyList(), { failed += it }, {}, {}) { t ->
            // The first tracked method (classes are walked in type order: Broken before Fine) throws.
            if (calls++ == 0) throw ClassCastException("probe") else t.track()
        }
        val ciphers = index.callSites.filter { it.ownerType == Track.CIPHER && it.methodName == "getInstance" }
        assertEquals(2, ciphers.size, "both methods are still indexed")
        assertEquals(ArgValue.Runtime, ciphers.single { it.location.symbol!!.startsWith("Lcom/bank/Broken;") }.resolvedArgs[0])
        assertEquals(c("AES/CBC/PKCS5Padding"), ciphers.single { it.location.symbol!!.startsWith("Lcom/bank/Fine;") }.resolvedArgs[0])
        assertEquals(1, failed.size)
        assertTrue(failed.single().startsWith("Lcom/bank/Broken;->"), failed.single())
    }

    // ---- zoo (FIX04 item 5): the demo bank key, R8 shape ----

    /** `object CryptoBox { val KEY = "DemoBank2027Key!".toByteArray(UTF_8) }` after R8: renamed Charsets, getClass() null checks. */
    @Test
    fun `a static key array built in clinit survives R8's getClass null checks and a renamed Charsets class`() {
        val charsets = """
            .class public Lu0;
            .super Ljava/lang/Object;
            .field public static final a:Ljava/nio/charset/Charset;
            .method static constructor <clinit>()V
                .registers 1
                const-string v0, "UTF-8"
                invoke-static {v0}, Ljava/nio/charset/Charset;->forName(Ljava/lang/String;)Ljava/nio/charset/Charset;
                move-result-object v0
                invoke-virtual {v0}, Ljava/lang/Object;->getClass()Ljava/lang/Class;
                sput-object v0, Lu0;->a:Ljava/nio/charset/Charset;
                return-void
            .end method
            """
        val box = """
            .class public Lx1;
            .super Ljava/lang/Object;
            .field public static final a:[B
            .method static constructor <clinit>()V
                .registers 2
                const-string v0, "DemoBank2027Key!"
                sget-object v1, Lu0;->a:Ljava/nio/charset/Charset;
                invoke-virtual {v0, v1}, Ljava/lang/String;->getBytes(Ljava/nio/charset/Charset;)[B
                move-result-object v0
                invoke-virtual {v0}, Ljava/lang/Object;->getClass()Ljava/lang/Class;
                sput-object v0, Lx1;->a:[B
                return-void
            .end method
            """
        val body = "sget-object v1, Lx1;->a:[B\ninvoke-virtual {v1}, Ljava/lang/Object;->getClass()Ljava/lang/Class;\n" +
            "const-string v3, \"AES\"\nnew-instance v2, $SKS\n$NEW_SKS\nreturn-void"
        val f = findings(body, 8, charsets, box)
        assertEquals(16, f.filterIsInstance<SecretKeyFound>().single().secret.length)
    }

    // ---- point 2: calls that write into an array ----

    private fun keyAfter(call: String, extraRegs: String = ""): ArgValue = arg(sites(keyBody(call, extraRegs), registers = 10), SKS, "<init>", 1)

    private fun keyBody(call: String, extraRegs: String = "") =
        """
        const/16 v0, 0x20
        new-array v1, v0, [B
        $extraRegs
        $call
        const-string v3, "AES"
        new-instance v2, $SKS
        $NEW_SKS
        return-void
        """

    @Test
    fun `new byte 32 filled by SecureRandom nextBytes is not a hard-coded key`() {
        val call = "new-instance v4, Ljava/security/SecureRandom;\n" +
            "invoke-direct {v4}, Ljava/security/SecureRandom;-><init>()V\n" +
            "invoke-virtual {v4, v1}, Ljava/security/SecureRandom;->nextBytes([B)V"
        assertEquals(ArgValue.Runtime, keyAfter(call))
        assertTrue(findings(keyBody(call), registers = 10).none { it is SecretKeyFound }, "no FIND-HARDCODED-KEY source")
    }

    @Test
    fun `every call form that writes into the array forgets it`() {
        val forms = listOf(
            "invoke-virtual {v4, v1}, Ljava/util/Random;->nextBytes([B)V",
            "invoke-virtual {v4, v1}, Lkotlin/random/Random;->nextBytes([B)[B",
            "const/4 v5, 0x0\ninvoke-virtual {v4, v1, v5}, Ljavax/crypto/Cipher;->doFinal([BI)I",
            "const/4 v5, 0x0\ninvoke-virtual/range {v4 .. v8}, Ljavax/crypto/Cipher;->update([BII[B)I",
            "const/4 v5, 0x0\ninvoke-virtual/range {v4 .. v9}, Ljavax/crypto/Cipher;->doFinal([BII[BI)I",
            "const/4 v5, 0x0\ninvoke-virtual {v4, v1, v5}, Ljavax/crypto/Mac;->doFinal([BI)V",
            "const/4 v5, 0x0\nconst/16 v6, 0x20\ninvoke-virtual {v4, v1, v5, v6}, Ljava/security/MessageDigest;->digest([BII)I",
            "const/4 v5, 0x0\ninvoke-static {v6, v5, v1, v5, v0}, Ljava/lang/System;->arraycopy(Ljava/lang/Object;ILjava/lang/Object;II)V",
            "invoke-static {v1, v7}, Ljava/util/Arrays;->fill([BB)V",
        )
        for (f in forms) {
            // update/doFinal with an output array: v8 is the output parameter, so point it at the key array.
            val call = if ("[BII[B" in f) "move-object v8, v1\n$f" else f
            assertEquals(ArgValue.Runtime, keyAfter(call), f)
        }
    }

    @Test
    fun `reading calls keep the array constant and a real constant key is still found`() {
        val read = "invoke-virtual {v4, v1}, Ljavax/crypto/Mac;->update([B)V"
        assertEquals(c("00".repeat(32)), keyAfter(read))
        val fill = "const/16 v7, 0x2a\ninvoke-static {v1, v7}, Ljava/util/Arrays;->fill([BB)V"
        assertEquals(c("2a".repeat(32)), keyAfter(fill))
        val literal = findings(
            """
            const/16 v0, 0x10
            new-array v1, v0, [B
            fill-array-data v1, :key
            const-string v3, "AES"
            new-instance v2, $SKS
            $NEW_SKS
            return-void
            :key
            .array-data 1
                0x1t 0x23t 0x45t 0x67t -0x77t -0x55t -0x33t -0x11t 0x10t 0x32t 0x54t 0x76t -0x68t -0x46t -0x24t -0x2t
            .end array-data
            """,
        )
        assertEquals(16, literal.filterIsInstance<SecretKeyFound>().single().secret.length)
    }
}
