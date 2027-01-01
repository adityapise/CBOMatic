package dev.cbomatic.analyzers.dex

import dev.cbomatic.analyzers.dex.DexTestSupport.apk
import dev.cbomatic.analyzers.dex.DexTestSupport.runAll
import dev.cbomatic.fixtures.android.DexBuilder
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DexFactsTest {
    private val app = DexBuilder.cls(
        "Lcom/bank/App;",
        registers = 6,
        body = """
            const-string v0, "q8Zr3xP0vL2mW9tK"
            const-string v1, "aaaaaaaaaaaaaaaaaaaaaa"
            new-instance v2, Lokhttp3/OkHttpClient;
            invoke-direct {v2}, Lokhttp3/OkHttpClient;-><init>()V
            invoke-static {}, Lorg/conscrypt/Conscrypt;->newProvider()Ljava/security/Provider;
            invoke-static {v0}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;
            const/4 v3, 0x1
            invoke-static {v3}, Lcom/bank/S;->d(I)Ljava/lang/String;
            invoke-static {v3}, Lcom/bank/S;->d(I)Ljava/lang/String;
            invoke-static {v3}, Lcom/bank/S;->d(I)Ljava/lang/String;
            invoke-static {}, Lcom/bank/S;->e()Ljava/lang/String;
            new-instance v4, Ldalvik/system/DexClassLoader;
            invoke-direct {v4, v0, v0, v0, v2}, Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V
            return-void
        """,
    )
    private val decryptor = """
        .class public Lcom/bank/S;
        .super Ljava/lang/Object;
        .method public static d(I)Ljava/lang/String;
            .registers 2
            const-string v0, ""
            return-object v0
        .end method
        .method public static e()Ljava/lang/String;
            .registers 1
            const-string v0, ""
            return-object v0
        .end method
    """
    private val buildConfig = """
        .class public final Lcom/bank/BuildConfig;
        .super Ljava/lang/Object;
        .field public static final DEBUG:Z = true
    """

    private fun facts(): DexFacts = runAll(
        apk(
            mapOf(
                "classes.dex" to DexBuilder.dex(
                    app, decryptor, buildConfig,
                    DexBuilder.cls("Lcom/bank/crypto/BaseProv;", superName = "Ljava/security/Provider;"),
                    DexBuilder.cls("Lcom/bank/crypto/MyProv;", superName = "Lcom/bank/crypto/BaseProv;"),
                ),
            ),
        ),
    ).getValue("classes.dex").facts.single()

    @Test
    fun `DexFacts fields follow the P06a rules`() {
        val f = facts()
        assertEquals("classes.dex", f.entry)
        assertFalse(f.offChain)
        assertEquals(setOf("com.bank.App", "com.bank.BuildConfig", "com.bank.S", "com.bank.crypto.BaseProv", "com.bank.crypto.MyProv"), f.definedClasses)
        assertEquals(
            listOf(
                ProviderInfo("com.bank.crypto.BaseProv", listOf("java.security.Provider")),
                ProviderInfo("com.bank.crypto.MyProv", listOf("com.bank.crypto.BaseProv", "java.security.Provider")),
            ),
            f.providerSubclasses,
        )
        assertEquals(setOf("okhttp3"), f.httpClients)
        assertTrue(f.conscryptInstalled)
        assertEquals(1, f.reflectionSites)
        assertEquals(3, f.decryptorMaxSites, "(I)String called 3 times; ()String does not count")
        assertEquals(listOf("com.bank.App"), f.loaderSites.map { it.method.substringBeforeLast('.') })
        assertEquals(1, f.loaderSiteCount)
        assertTrue(f.debuggableHints)
        assertEquals(0, f.calledOccurrencesNonLibrary)
        assertEquals(5, f.methodCount, "App 1 + S 2 + BaseProv 1 + MyProv 1")
        assertTrue(f.codeBytes > 0)
    }

    @Test
    fun `string stats count long strings and the high-entropy ones`() {
        val f = facts()
        val long = listOf("q8Zr3xP0vL2mW9tK", "aaaaaaaaaaaaaaaaaaaaaa")
        assertTrue(f.stringStats.longStrings >= long.size)
        assertEquals(1, long.count { DexFactsBuilder.entropy(it) >= 4.0 })
        assertEquals(4.0, DexFactsBuilder.entropy("q8Zr3xP0vL2mW9tK"), 1e-9)
        assertTrue(f.stringStats.highEntropy >= 1)
    }

    @Test
    fun `HttpsURLConnection and cronet are seen from type references`() {
        val b = DexBuilder.dex(
            DexBuilder.cls(
                "Lcom/bank/Net;",
                body = "const/4 v0, 0x0\ncheck-cast v0, Ljavax/net/ssl/HttpsURLConnection;\ninvoke-static {}, Lorg/chromium/net/CronetEngine;->x()V\nreturn-void",
            ),
        )
        val f = runAll(apk(mapOf("classes.dex" to b))).getValue("classes.dex").facts.single()
        assertEquals(setOf("HttpsURLConnection", "cronet"), f.httpClients)
        assertFalse(f.debuggableHints)
    }
}
