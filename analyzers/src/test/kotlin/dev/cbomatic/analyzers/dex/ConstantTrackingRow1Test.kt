package dev.cbomatic.analyzers.dex

import dev.cbomatic.analyzers.dex.Track.CIPHER
import dev.cbomatic.analyzers.dex.Track.GET_CIPHER
import dev.cbomatic.analyzers.dex.Track.NEW_SKS
import dev.cbomatic.analyzers.dex.Track.SKS
import dev.cbomatic.analyzers.dex.Track.arg
import dev.cbomatic.analyzers.dex.Track.c
import dev.cbomatic.analyzers.dex.Track.sites
import dev.cbomatic.api.ArgValue
import kotlin.test.Test
import kotlin.test.assertEquals

/** §5.1.2 row 1: one DEX-level test per intra-procedural source. */
class ConstantTrackingRow1Test {
    private val kg = "Ljavax/crypto/KeyGenerator;"
    private val keyInit = "invoke-virtual {v4, v1}, Ljavax/crypto/KeyGenerator;->init(I)V"

    private fun keySize(load: String): ArgValue = arg(sites("$load\n$keyInit\nreturn-void"), kg, "init", 1)

    @Test
    fun `const-string`() {
        assertEquals(c("AES/CBC/PKCS5Padding"), arg(sites("const-string v0, \"AES/CBC/PKCS5Padding\"\n$GET_CIPHER\nreturn-void"), CIPHER, "getInstance", 0))
    }

    @Test
    fun `const literals of every width`() {
        assertEquals(c("7"), keySize("const/4 v1, 0x7"))
        assertEquals(c("256"), keySize("const/16 v1, 0x100"))
        assertEquals(c("100000"), keySize("const v1, 0x186a0"))
        assertEquals(c("65536"), keySize("const/high16 v1, 0x10000"))
    }

    @Test
    fun `move, move-from16 and move-object`() {
        assertEquals(c("128"), keySize("const/16 v0, 0x80\nmove v1, v0"))
        assertEquals(c("192"), keySize("const/16 v0, 0xc0\nmove/from16 v1, v0"))
        val s = sites("const-string v5, \"DESede\"\nmove-object v0, v5\n$GET_CIPHER\nreturn-void")
        assertEquals(c("DESede"), arg(s, CIPHER, "getInstance", 0))
    }

    @Test
    fun `fill-array-data gives the key bytes`() {
        val s = sites(
            """
            const/16 v0, 0x4
            new-array v1, v0, [B
            fill-array-data v1, :key
            const-string v3, "AES"
            new-instance v2, $SKS
            $NEW_SKS
            return-void
            :key
            .array-data 1
                0x1t 0x2t -0x1t 0x7ft
            .end array-data
            """,
        )
        assertEquals(c("0102ff7f"), arg(s, SKS, "<init>", 1))
    }

    @Test
    fun `new byte 16 passed straight to IvParameterSpec is an all-zero constant IV`() {
        val s = sites(
            """
            const/16 v0, 0x10
            new-array v1, v0, [B
            new-instance v2, Ljavax/crypto/spec/IvParameterSpec;
            invoke-direct {v2, v1}, Ljavax/crypto/spec/IvParameterSpec;-><init>([B)V
            return-void
            """,
        )
        assertEquals(c("0".repeat(32)), arg(s, "Ljavax/crypto/spec/IvParameterSpec;", "<init>", 1))
    }

    @Test
    fun `aput with constant index and value`() {
        val s = sites(
            """
            const/4 v0, 0x2
            new-array v1, v0, [B
            const/4 v5, 0x1
            const/4 v6, 0x7
            aput-byte v6, v1, v5
            const-string v3, "AES"
            new-instance v2, $SKS
            $NEW_SKS
            return-void
            """,
        )
        assertEquals(c("0007"), arg(s, SKS, "<init>", 1))
    }

    @Test
    fun `filled-new-array of strings gives the protocol list`() {
        val s = sites(
            """
            const-string v0, "TLSv1"
            const-string v1, "TLSv1.1"
            filled-new-array {v0, v1}, [Ljava/lang/String;
            move-result-object v2
            invoke-virtual {v3, v2}, Ljavax/net/ssl/SSLSocket;->setEnabledProtocols([Ljava/lang/String;)V
            return-void
            """,
        )
        assertEquals(c("TLSv1\nTLSv1.1"), arg(s, "Ljavax/net/ssl/SSLSocket;", "setEnabledProtocols", 1))
    }

    @Test
    fun `or-int of constants (KeyProperties purposes)`() {
        val s = sites(
            """
            const/4 v0, 0x4
            const/16 v1, 0x8
            or-int/2addr v0, v1
            or-int/lit8 v2, v0, 0x1
            const-string v3, "k"
            new-instance v4, Landroid/security/keystore/KeyGenParameterSpec${'$'}Builder;
            invoke-direct {v4, v3, v2}, Landroid/security/keystore/KeyGenParameterSpec${'$'}Builder;-><init>(Ljava/lang/String;I)V
            return-void
            """,
        )
        assertEquals(c("13"), arg(s, "Landroid/security/keystore/KeyGenParameterSpec\$Builder;", "<init>", 2))
    }

    @Test
    fun `StringBuilder in the D8 form (M0-09 F5) with constant parts`() {
        val s = sites(
            """
            new-instance v0, Ljava/lang/StringBuilder;
            const-string v1, "AES/"
            invoke-direct {v0, v1}, Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V
            const-string v1, "CBC"
            invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
            const/16 v2, 0x2f
            invoke-virtual {v0, v2}, Ljava/lang/StringBuilder;->append(C)Ljava/lang/StringBuilder;
            move-result-object v0
            const-string v1, "PKCS5Padding"
            invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
            invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
            move-result-object v0
            $GET_CIPHER
            return-void
            """,
        )
        assertEquals(c("AES/CBC/PKCS5Padding"), arg(s, CIPHER, "getInstance", 0))
    }

    @Test
    fun `a non-constant append makes the builder runtime`() {
        val s = sites(
            """
            new-instance v0, Ljava/lang/StringBuilder;
            invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
            invoke-virtual {v0, v7}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
            invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
            move-result-object v0
            $GET_CIPHER
            return-void
            """,
        )
        assertEquals(ArgValue.Runtime, arg(s, CIPHER, "getInstance", 0))
    }

    @Test
    fun `String concat`() {
        val s = sites(
            """
            const-string v1, "AES"
            const-string v2, "/GCM/NoPadding"
            invoke-virtual {v1, v2}, Ljava/lang/String;->concat(Ljava/lang/String;)Ljava/lang/String;
            move-result-object v0
            $GET_CIPHER
            return-void
            """,
        )
        assertEquals(c("AES/GCM/NoPadding"), arg(s, CIPHER, "getInstance", 0))
    }

    @Test
    fun `getBytes with no charset and with UTF-8`() {
        for (call in listOf(
            "invoke-virtual {v5}, Ljava/lang/String;->getBytes()[B",
            "const-string v6, \"UTF-8\"\ninvoke-virtual {v5, v6}, Ljava/lang/String;->getBytes(Ljava/lang/String;)[B",
            "sget-object v6, Ljava/nio/charset/StandardCharsets;->UTF_8:Ljava/nio/charset/Charset;\ninvoke-virtual {v5, v6}, Ljava/lang/String;->getBytes(Ljava/nio/charset/Charset;)[B",
        )) {
            val s = sites("const-string v5, \"key!\"\n$call\nmove-result-object v1\nconst-string v3, \"AES\"\nnew-instance v2, $SKS\n$NEW_SKS\nreturn-void")
            assertEquals(c("6b657921"), arg(s, SKS, "<init>", 1), call)
        }
        val other = sites(
            "const-string v5, \"key!\"\nconst-string v6, \"UTF-16\"\ninvoke-virtual {v5, v6}, Ljava/lang/String;->getBytes(Ljava/lang/String;)[B\n" +
                "move-result-object v1\nconst-string v3, \"AES\"\nnew-instance v2, $SKS\n$NEW_SKS\nreturn-void",
        )
        assertEquals(ArgValue.Runtime, arg(other, SKS, "<init>", 1), "other charsets are TOP")
    }

    @Test
    fun `toCharArray into PBEKeySpec`() {
        val s = sites(
            """
            const-string v5, "hunter2"
            invoke-virtual {v5}, Ljava/lang/String;->toCharArray()[C
            move-result-object v1
            new-instance v2, Ljavax/crypto/spec/PBEKeySpec;
            invoke-direct {v2, v1}, Ljavax/crypto/spec/PBEKeySpec;-><init>([C)V
            return-void
            """,
        )
        assertEquals(c("hunter2"), arg(s, "Ljavax/crypto/spec/PBEKeySpec;", "<init>", 1))
    }

    @Test
    fun `new String from constant bytes`() {
        val s = sites(
            """
            const/4 v0, 0x3
            new-array v1, v0, [B
            fill-array-data v1, :b
            new-instance v0, Ljava/lang/String;
            invoke-direct {v0, v1}, Ljava/lang/String;-><init>([B)V
            $GET_CIPHER
            return-void
            :b
            .array-data 1
                0x52t 0x43t 0x34t
            .end array-data
            """,
        )
        assertEquals(c("RC4"), arg(s, CIPHER, "getInstance", 0))
    }

    @Test
    fun `an array passed to an unknown call is no longer constant`() {
        val s = sites(
            """
            const/16 v0, 0x10
            new-array v1, v0, [B
            invoke-static {v1}, Lcom/bank/Rng;->fill([B)V
            const-string v3, "AES"
            new-instance v2, $SKS
            $NEW_SKS
            return-void
            """,
        )
        assertEquals(ArgValue.Runtime, arg(s, SKS, "<init>", 1))
    }

    @Test
    fun `a value assigned in a try block reaches the catch handler joined`() {
        val s = sites(
            """
            const-string v0, "AES/GCM/NoPadding"
            :try_start
            invoke-static {}, Lcom/bank/X;->risky()V
            const-string v0, "AES/CBC/PKCS5Padding"
            invoke-static {}, Lcom/bank/X;->risky()V
            :try_end
            .catch Ljava/lang/Exception; {:try_start .. :try_end} :handler
            return-void
            :handler
            move-exception v5
            $GET_CIPHER
            return-void
            """,
        )
        assertEquals(ArgValue.Possible(listOf(c("AES/CBC/PKCS5Padding"), c("AES/GCM/NoPadding")).map { it as ArgValue.Const }), arg(s, CIPHER, "getInstance", 0))
    }

    @Test
    fun `a loop appending to a builder ends and gives runtime`() {
        val s = sites(
            """
            new-instance v0, Ljava/lang/StringBuilder;
            invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
            :loop
            const-string v1, "ab"
            invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
            if-eqz v7, :loop
            invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
            move-result-object v0
            $GET_CIPHER
            return-void
            """,
        )
        assertEquals(ArgValue.Runtime, arg(s, CIPHER, "getInstance", 0))
    }

    @Test
    fun `a null object argument is runtime`() {
        val s = sites("const/4 v0, 0x0\n$GET_CIPHER\nreturn-void")
        assertEquals(ArgValue.Runtime, arg(s, CIPHER, "getInstance", 0))
    }
}
