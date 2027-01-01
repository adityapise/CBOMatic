package dev.cbomatic.analyzers.dex

import dev.cbomatic.api.CodeFinding
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.fixtures.android.DexBuilder
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** §5.3 / A.16 trust-all `X509TrustManager` tests, each on a DEX built from smali. */
class TrustAllDetectorTest {
    private val certs = "[Ljava/security/cert/X509Certificate;"
    private val tmf = "Ljavax/net/ssl/X509TrustManager;"

    private fun run(vararg classes: String): List<CodeFinding> =
        TlsCodeDetector(DexIndexer.build(DexBuilder.dex(*classes), "classes.dex")).findings()

    /** A trust manager whose `checkServerTrusted` has [body]; the other two methods are plain. */
    private fun tm(name: String, body: String, registers: Int = 4, iface: String = tmf, extra: String = "") = """
        .class public $name
        .super ${if (iface == tmf) "Ljava/lang/Object;" else iface}
        ${if (iface == tmf) ".implements $tmf" else ""}
        $extra
        .field private delegate:$tmf

        .method public checkClientTrusted(${certs}Ljava/lang/String;)V
            .registers 3
            return-void
        .end method

        .method public checkServerTrusted(${certs}Ljava/lang/String;)V
            .registers $registers
            ${body.trimIndent().lines().joinToString("\n            ")}
        .end method

        .method public getAcceptedIssuers()$certs
            .registers 2
            const/4 v0, 0
            return-object v0
        .end method
    """

    private fun codes(f: List<CodeFinding>) = f.map { it.code }

    @Test
    fun `empty checkServerTrusted - hit`() {
        val f = run(tm("Lcom/bank/Lax;", "return-void")).single()
        assertEquals("TRUST_ALL", f.code)
        assertEquals("Lcom/bank/Lax;->checkServerTrusted([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V", f.loc.symbol)
        assertEquals(OwnerHint.CodePackage("com.bank.Lax"), f.componentHint)
        assertEquals("jsse", f.stack, "placeholder until the TLS analyzer resolves the stack")
    }

    @Test
    fun `only returns after a length check - hit`() {
        val body = """
            array-length v0, p1
            if-nez v0, :done
            return-void
            :done
            return-void
        """
        assertEquals(listOf("TRUST_ALL"), codes(run(tm("Lcom/bank/Lax;", body))))
    }

    @Test
    fun `log-only - hit`() {
        val body = """
            const-string v0, "TM"
            invoke-static {v0, p2}, Landroid/util/Log;->d(Ljava/lang/String;Ljava/lang/String;)I
            sget-object v1, Ljava/lang/System;->out:Ljava/io/PrintStream;
            invoke-virtual {v1, p2}, Ljava/io/PrintStream;->println(Ljava/lang/String;)V
            return-void
        """
        assertEquals(listOf("TRUST_ALL"), codes(run(tm("Lcom/bank/Lax;", body))))
    }

    @Test
    fun `a renamed logger is any other invoke - no hit`() {
        val body = """
            invoke-static {p2}, Lcom/bank/a/b;->a(Ljava/lang/String;)V
            return-void
        """
        assertEquals(emptyList(), run(tm("Lcom/bank/Lax;", body)))
    }

    @Test
    fun `catch-and-drop around the delegate - hit`() {
        val body = """
            :try_start
            iget-object v0, p0, Lcom/bank/Lax;->delegate:$tmf
            invoke-interface {v0, p1, p2}, $tmf->checkServerTrusted(${certs}Ljava/lang/String;)V
            :try_end
            .catch Ljava/security/cert/CertificateException; {:try_start .. :try_end} :caught
            return-void
            :caught
            move-exception v1
            invoke-virtual {v1}, Ljava/security/cert/CertificateException;->printStackTrace()V
            return-void
        """
        assertEquals(listOf("TRUST_ALL"), codes(run(tm("Lcom/bank/Lax;", body))))
    }

    @Test
    fun `catch that rethrows on every path - no hit`() {
        val body = """
            :try_start
            iget-object v0, p0, Lcom/bank/Strict;->delegate:$tmf
            invoke-interface {v0, p1, p2}, $tmf->checkServerTrusted(${certs}Ljava/lang/String;)V
            :try_end
            .catch Ljava/security/cert/CertificateException; {:try_start .. :try_end} :caught
            return-void
            :caught
            move-exception v1
            const-string v2, "TM"
            invoke-static {v2, v2}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;)I
            throw v1
        """
        assertEquals(emptyList(), run(tm("Lcom/bank/Strict;", body)))
    }

    @Test
    fun `a swallowed logging call followed by the real check - no hit`() {
        val body = """
            :try_start
            const-string v0, "TM"
            invoke-static {v0, p2}, Landroid/util/Log;->d(Ljava/lang/String;Ljava/lang/String;)I
            :try_end
            .catch Ljava/lang/Exception; {:try_start .. :try_end} :caught
            :caught
            iget-object v1, p0, Lcom/bank/Strict;->delegate:$tmf
            invoke-interface {v1, p1, p2}, $tmf->checkServerTrusted(${certs}Ljava/lang/String;)V
            return-void
        """
        assertEquals(emptyList(), run(tm("Lcom/bank/Strict;", body)))
    }

    @Test
    fun `checkValidity-only - hit`() {
        val body = """
            const/4 v0, 0
            aget-object v1, p1, v0
            invoke-virtual {v1}, Ljava/security/cert/X509Certificate;->checkValidity()V
            return-void
        """
        assertEquals(listOf("TRUST_ALL"), codes(run(tm("Lcom/bank/Lax;", body))))
    }

    @Test
    fun `delegating to a TrustManagerFactory trust manager - no hit, getAcceptedIssuers null alone - no hit`() {
        val body = """
            iget-object v0, p0, Lcom/bank/Pinned;->delegate:$tmf
            invoke-interface {v0, p1, p2}, $tmf->checkServerTrusted(${certs}Ljava/lang/String;)V
            return-void
        """
        assertEquals(emptyList(), run(tm("Lcom/bank/Pinned;", body)))
    }

    @Test
    fun `Kotlin parameter null checks do not hide an empty body`() {
        val body = """
            const-string v0, "chain"
            invoke-static {p1, v0}, Lkotlin/jvm/internal/Intrinsics;->checkNotNullParameter(Ljava/lang/Object;Ljava/lang/String;)V
            return-void
        """
        assertEquals(listOf("TRUST_ALL"), codes(run(tm("Lcom/bank/Lax;", body))))
    }

    @Test
    fun `X509ExtendedTrustManager subclass and a subclass of an in-file trust manager - hit`() {
        val ext = tm("Lcom/bank/Ext;", "return-void", iface = "Ljavax/net/ssl/X509ExtendedTrustManager;")
        val f = run(ext)
        assertEquals(listOf("TRUST_ALL"), codes(f))
        val base = tm("Lcom/bank/Base;", "return-void")
        val child = tm("Lcom/bank/Child;", "return-void", iface = "Lcom/bank/Base;")
        assertEquals(listOf("Lcom/bank/Base;", "Lcom/bank/Child;"), run(base, child).map { it.loc.symbol!!.substringBefore("->") })
    }

    @Test
    fun `an anonymous trust manager is reported at its enclosing method`() {
        val extra = """
            .annotation system Ldalvik/annotation/EnclosingMethod;
                value = Lcom/bank/Net;->client()V
            .end annotation
        """
        val net = """
            .class public Lcom/bank/Net;
            .super Ljava/lang/Object;
            .method public static client()V
                .registers 2
                new-instance v0, Lcom/bank/Net${'$'}1;
                return-void
            .end method
        """
        val f = run(tm("Lcom/bank/Net\$1;", "return-void", extra = extra), net).single()
        assertEquals("Lcom/bank/Net;->client()V", f.loc.symbol)
        assertEquals(OwnerHint.CodePackage("com.bank.Net"), f.componentHint)
    }

    @Test
    fun `a class that is not a trust manager is ignored`() {
        val plain = """
            .class public Lcom/bank/Other;
            .super Ljava/lang/Object;
            .method public checkServerTrusted(${certs}Ljava/lang/String;)V
                .registers 3
                return-void
            .end method
        """
        assertTrue(run(plain).isEmpty())
    }
}
