package dev.cbomatic.analyzers.dex

import dev.cbomatic.api.CodeFinding
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.fixtures.android.DexBuilder
import kotlin.test.Test
import kotlin.test.assertEquals

/** §5.3 allow-all `HostnameVerifier`: constant `true`, lambda classes, `AllowAllHostnameVerifier`, `ALLOW_ALL_HOSTNAME_VERIFIER`. */
class HostnameVerifierDetectorTest {
    private val hv = "Ljavax/net/ssl/HostnameVerifier;"
    private val verifyDesc = "(Ljava/lang/String;Ljavax/net/ssl/SSLSession;)Z"

    private fun run(vararg classes: String): List<CodeFinding> =
        TlsCodeDetector(DexIndexer.build(DexBuilder.dex(*classes), "classes.dex")).findings()

    private fun verifier(name: String, body: String, extra: String = "") = """
        .class public $name
        .super Ljava/lang/Object;
        .implements $hv
        $extra
        .method public verify$verifyDesc
            .registers 4
            ${body.trimIndent().lines().joinToString("\n            ")}
        .end method
    """

    private fun klass(name: String, method: String) = """
        .class public $name
        .super Ljava/lang/Object;
        $method
    """

    @Test
    fun `verify returns constant true - hit`() {
        val f = run(verifier("Lcom/bank/Any;", "const/4 v0, 1\nreturn v0")).single()
        assertEquals("HOSTNAME_ALL", f.code)
        assertEquals("Lcom/bank/Any;->verify$verifyDesc", f.loc.symbol)
    }

    @Test
    fun `verify returns false, branches or delegates - no hit`() {
        assertEquals(emptyList(), run(verifier("Lcom/bank/No;", "const/4 v0, 0\nreturn v0")))
        val branch = """
            const/4 v0, 1
            if-eqz p1, :no
            return v0
            :no
            const/4 v0, 0
            return v0
        """
        assertEquals(emptyList(), run(verifier("Lcom/bank/Branch;", branch)))
        val delegate = """
            invoke-static {}, Ljavax/net/ssl/HttpsURLConnection;->getDefaultHostnameVerifier()$hv
            move-result-object v0
            invoke-interface {v0, p1, p2}, $hv->verify$verifyDesc
            move-result v1
            return v1
        """
        assertEquals(emptyList(), run(verifier("Lcom/bank/Default;", delegate)))
    }

    @Test
    fun `D8 lambda class forwarding to a lambda body that returns true - hit at the creating method`() {
        val lambda = "Lcom/bank/Login\$\$ExternalSyntheticLambda0;"
        val forward = "invoke-static {p1, p2}, Lcom/bank/Login;->lambda\$client\$0$verifyDesc\nmove-result v0\nreturn v0"
        val login = klass(
            "Lcom/bank/Login;",
            """
            .method public static client()V
                .registers 2
                new-instance v0, $lambda
                invoke-direct {v0}, $lambda-><init>()V
                return-void
            .end method

            .method private static synthetic lambda${'$'}client${'$'}0$verifyDesc
                .registers 3
                const/4 v0, 1
                return v0
            .end method
            """,
        )
        val f = run(verifier(lambda, forward), login).single()
        assertEquals("HOSTNAME_ALL", f.code)
        assertEquals("Lcom/bank/Login;->client()V", f.loc.symbol)
        assertEquals(OwnerHint.CodePackage("com.bank.Login"), f.componentHint)
    }

    @Test
    fun `new AllowAllHostnameVerifier and the ALLOW_ALL_HOSTNAME_VERIFIER field - hit at each site`() {
        val allowAll = "Lorg/apache/http/conn/ssl/AllowAllHostnameVerifier;"
        val c = klass(
            "Lcom/bank/Http;",
            """
            .method public static a()V
                .registers 2
                new-instance v0, $allowAll
                invoke-direct {v0}, $allowAll-><init>()V
                return-void
            .end method

            .method public static b()V
                .registers 2
                sget-object v0, Lorg/apache/http/conn/ssl/SSLSocketFactory;->ALLOW_ALL_HOSTNAME_VERIFIER:Lorg/apache/http/conn/ssl/X509HostnameVerifier;
                return-void
            .end method
            """,
        )
        val f = run(c)
        assertEquals(listOf("Lcom/bank/Http;->a()V", "Lcom/bank/Http;->b()V"), f.map { it.loc.symbol })
        assertEquals(listOf("HOSTNAME_ALL", "HOSTNAME_ALL"), f.map { it.code })
    }

    /** A `LambdaMetafactory` `invoke-custom` making a HostnameVerifier from `lambda$client$0` (DEX 038, API 26). */
    private fun indyClient(result: Int): String {
        val impl = "Lcom/bank/Indy;->lambda\$client\$0$verifyDesc"
        val bootstrap = "Ljava/lang/invoke/LambdaMetafactory;->metafactory(Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;" +
            "Ljava/lang/invoke/MethodType;Ljava/lang/invoke/MethodType;Ljava/lang/invoke/MethodHandle;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/CallSite;"
        return klass(
            "Lcom/bank/Indy;",
            """
            .method public static client()$hv
                .registers 1
                invoke-custom {}, call_site_0("verify", ()$hv, $verifyDesc, invoke-static@$impl, $verifyDesc)@$bootstrap
                move-result-object v0
                return-object v0
            .end method

            .method private static synthetic lambda${'$'}client${'$'}0$verifyDesc
                .registers 3
                const/4 v0, $result
                return v0
            .end method
            """,
        )
    }

    @Test
    fun `invoke-custom lambda whose body returns true - hit at the call site, false - no hit`() {
        val idx = DexIndexer.build(DexBuilder.dex(indyClient(1), apiLevel = 26), "classes.dex")
        assertEquals("Lcom/bank/Indy;->lambda\$client\$0$verifyDesc", idx.lambdaSites.single().implMethod)
        val f = TlsCodeDetector(idx).findings().single()
        assertEquals("HOSTNAME_ALL", f.code)
        assertEquals("Lcom/bank/Indy;->client()$hv", f.loc.symbol)
        assertEquals(0L, f.loc.offset)
        assertEquals(emptyList(), TlsCodeDetector(DexIndexer.build(DexBuilder.dex(indyClient(0), apiLevel = 26), "classes.dex")).findings())
    }

    @Test
    fun `a subclass of AllowAllHostnameVerifier - hit at the class`() {
        val sub = ".class public Lcom/bank/Lenient;\n.super Lorg/apache/http/conn/ssl/AllowAllHostnameVerifier;"
        val f = run(sub).single()
        assertEquals("HOSTNAME_ALL", f.code)
        assertEquals("Lcom/bank/Lenient;", f.loc.symbol)
        assertEquals(OwnerHint.CodePackage("com.bank.Lenient"), f.componentHint)
    }

    @Test
    fun `the field initialiser inside a bundled apache SSLSocketFactory is not a use`() {
        val c = klass(
            "Lorg/apache/http/conn/ssl/SSLSocketFactory;",
            """
            .method static constructor <clinit>()V
                .registers 1
                new-instance v0, Lorg/apache/http/conn/ssl/AllowAllHostnameVerifier;
                return-void
            .end method
            """,
        )
        assertEquals(emptyList(), run(c))
    }
}
