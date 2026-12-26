package dev.cbomatic.analyzers.dex

import dev.cbomatic.analyzers.dex.Track.CIPHER
import dev.cbomatic.analyzers.dex.Track.SKS
import dev.cbomatic.analyzers.dex.Track.arg
import dev.cbomatic.analyzers.dex.Track.c
import dev.cbomatic.analyzers.dex.Track.sites
import dev.cbomatic.api.ArgValue
import kotlin.test.Test
import kotlin.test.assertEquals

/** §5.1.2 row 2: static fields from static_values and single constant stores in <clinit>. */
class ConstantTrackingRow2Test {
    private val useAlg = """
        sget-object v0, Lcom/bank/Cfg;->ALG:Ljava/lang/String;
        invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
        return-void
    """

    private fun cfg(fields: String, clinit: String = "", extra: String = "") = """
        .class public Lcom/bank/Cfg;
        .super Ljava/lang/Object;
        $fields
        ${if (clinit.isEmpty()) "" else ".method static constructor <clinit>()V\n.registers 4\n$clinit\nreturn-void\n.end method"}
        $extra
    """

    @Test
    fun `a static final String with static_values (Java constant)`() {
        val s = sites(useAlg, 8, cfg(".field public static final ALG:Ljava/lang/String; = \"AES/ECB/PKCS5Padding\""))
        assertEquals(c("AES/ECB/PKCS5Padding"), arg(s, CIPHER, "getInstance", 0))
    }

    @Test
    fun `a single constant store in clinit (Kotlin non-const val in an object)`() {
        val s = sites(
            useAlg, 8,
            cfg(".field private static final ALG:Ljava/lang/String;", "const-string v0, \"DES\"\nsput-object v0, Lcom/bank/Cfg;->ALG:Ljava/lang/String;"),
        )
        assertEquals(c("DES"), arg(s, CIPHER, "getInstance", 0))
    }

    @Test
    fun `an int static from static_values`() {
        val s = sites(
            "sget v1, Lcom/bank/Cfg;->SIZE:I\ninvoke-virtual {v4, v1}, Ljavax/crypto/KeyGenerator;->init(I)V\nreturn-void", 8,
            cfg(".field public static final SIZE:I = 0x40"),
        )
        assertEquals(c("64"), arg(s, "Ljavax/crypto/KeyGenerator;", "init", 1))
    }

    @Test
    fun `a static byte array built in clinit reaches SecretKeySpec`() {
        val s = sites(
            """
            sget-object v1, Lcom/bank/Cfg;->KEY:[B
            const-string v3, "AES"
            new-instance v2, $SKS
            invoke-direct {v2, v1, v3}, $SKS-><init>([BLjava/lang/String;)V
            return-void
            """,
            8,
            cfg(
                ".field private static final KEY:[B",
                "const/4 v0, 0x2\nnew-array v0, v0, [B\nfill-array-data v0, :k\nsput-object v0, Lcom/bank/Cfg;->KEY:[B\nreturn-void\n:k\n.array-data 1\n0x11t 0x22t\n.end array-data",
            ),
        )
        assertEquals(c("1122"), arg(s, SKS, "<init>", 1))
    }

    @Test
    fun `a static written in clinit and in another method is runtime`() {
        val s = sites(
            useAlg, 8,
            cfg(
                ".field public static ALG:Ljava/lang/String;",
                "const-string v0, \"DES\"\nsput-object v0, Lcom/bank/Cfg;->ALG:Ljava/lang/String;",
                ".method public static set()V\n.registers 2\nconst-string v0, \"AES\"\nsput-object v0, Lcom/bank/Cfg;->ALG:Ljava/lang/String;\nreturn-void\n.end method",
            ),
        )
        assertEquals(ArgValue.Runtime, arg(s, CIPHER, "getInstance", 0))
    }

    @Test
    fun `a static stored twice in clinit is runtime, as is a static_values field also stored elsewhere`() {
        val twice = sites(
            useAlg, 8,
            cfg(
                ".field public static ALG:Ljava/lang/String;",
                "const-string v0, \"DES\"\nsput-object v0, Lcom/bank/Cfg;->ALG:Ljava/lang/String;\nconst-string v0, \"AES\"\nsput-object v0, Lcom/bank/Cfg;->ALG:Ljava/lang/String;",
            ),
        )
        assertEquals(ArgValue.Runtime, arg(twice, CIPHER, "getInstance", 0))
        val overwritten = sites(
            useAlg, 8,
            cfg(
                ".field public static ALG:Ljava/lang/String; = \"DES\"",
                extra = ".method public static set()V\n.registers 2\nconst-string v0, \"AES\"\nsput-object v0, Lcom/bank/Cfg;->ALG:Ljava/lang/String;\nreturn-void\n.end method",
            ),
        )
        assertEquals(ArgValue.Runtime, arg(overwritten, CIPHER, "getInstance", 0))
    }

    @Test
    fun `a static of a class in another DEX file stays runtime (v0_1 limit)`() {
        assertEquals(ArgValue.Runtime, arg(sites(useAlg), CIPHER, "getInstance", 0))
    }
}
