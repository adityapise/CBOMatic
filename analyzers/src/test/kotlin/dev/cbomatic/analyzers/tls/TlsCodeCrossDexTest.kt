package dev.cbomatic.analyzers.tls

import dev.cbomatic.analyzers.dex.DexIndexer
import dev.cbomatic.analyzers.dex.DexTestSupport
import dev.cbomatic.analyzers.dex.TlsCodeDetector
import dev.cbomatic.analyzers.tls.TlsTestSupport.manifests
import dev.cbomatic.analyzers.tls.TlsTestSupport.model
import dev.cbomatic.analyzers.tls.TlsTestSupport.run
import dev.cbomatic.api.CodeFinding
import dev.cbomatic.fixtures.android.DexBuilder
import kotlin.test.Test
import kotlin.test.assertEquals

/** Risky TLS code whose class hierarchy spans DEX files: judged per file, kept against every file (owner decision 19 Dec 2026). */
class TlsCodeCrossDexTest {
    private val certs = "[Ljava/security/cert/X509Certificate;"
    private val tm = "Ljavax/net/ssl/X509TrustManager;"

    private fun cls(name: String, superName: String, iface: String? = null, body: String? = null) = """
        .class public $name
        .super $superName
        ${iface?.let { ".implements $it" } ?: ""}
        ${body?.let {
        """
        .method public checkServerTrusted(${certs}Ljava/lang/String;)V
            .registers 3
            $it
        .end method
        """
    } ?: ""}
    """

    /** Runs the DEX analyzer on each file, then the TLS analyzer on all their facts. */
    private fun codes(files: Map<String, ByteArray>): List<CodeFinding> {
        val facts = DexTestSupport.runAll(DexTestSupport.apk(files)).values.flatMap { it.facts }
        return run(manifests(model(nsc = null), null), facts).result.findings.filterIsInstance<CodeFinding>()
    }

    // A delegating base trust manager: its own body is not trust-all.
    private val base = cls("Lcom/bank/Base;", "Ljava/lang/Object;", tm, "invoke-static {}, Lcom/bank/Check;->run()V\nreturn-void")

    @Test
    fun `trust manager whose parent class is in another DEX file - hit, and not visible from its own file alone`() {
        val child = cls("Lcom/bank/Child;", "Lcom/bank/Base;", body = "return-void")
        val dex2 = DexBuilder.dex(child)
        assertEquals(emptyList(), TlsCodeDetector(DexIndexer.build(dex2, "classes2.dex")).findings(), "one file cannot tell")
        val f = codes(mapOf("classes.dex" to DexBuilder.dex(base), "classes2.dex" to dex2)).single()
        assertEquals("TRUST_ALL", f.code)
        assertEquals("classes2.dex", f.loc.file)
        assertEquals("Lcom/bank/Child;->checkServerTrusted(${certs}Ljava/lang/String;)V", f.loc.symbol)
        assertEquals("platform", f.stack)
    }

    @Test
    fun `parent in another DEX file that is not a trust manager - no hit`() {
        val plainBase = cls("Lcom/bank/Base;", "Ljava/lang/Object;")
        val child = cls("Lcom/bank/Child;", "Lcom/bank/Base;", body = "return-void")
        assertEquals(emptyList(), codes(mapOf("classes.dex" to DexBuilder.dex(plainBase), "classes2.dex" to DexBuilder.dex(child))))
    }

    @Test
    fun `AllowAllHostnameVerifier subclass in one DEX file, created in another - hit at the subclass`() {
        val sub = ".class public Lcom/bank/Lenient;\n.super Lcom/bank/Mid;"
        val mid = ".class public Lcom/bank/Mid;\n.super Lorg/apache/http/conn/ssl/AllowAllHostnameVerifier;"
        val user = """
            .class public Lcom/bank/Http;
            .super Ljava/lang/Object;
            .method public static a()V
                .registers 1
                new-instance v0, Lcom/bank/Lenient;
                return-void
            .end method
        """
        val f = codes(mapOf("classes.dex" to DexBuilder.dex(user, mid), "classes2.dex" to DexBuilder.dex(sub)))
        assertEquals(listOf("classes.dex" to "Lcom/bank/Mid;", "classes2.dex" to "Lcom/bank/Lenient;"), f.map { it.loc.file to it.loc.symbol })
        assertEquals(listOf("HOSTNAME_ALL", "HOSTNAME_ALL"), f.map { it.code })
    }
}
