package dev.cbomatic.analyzers.dex.sinks

import dev.cbomatic.analyzers.dex.DexIndexer
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.fixtures.android.DexBuilder
import dev.cbomatic.fixtures.android.FakeContext
import kotlin.test.Test
import kotlin.test.assertEquals

/** §5.1.2: findings in synthetic code are reported at the method that owns it. */
class SyntheticClassTest {
    private val cipherCall = """
            const-string v0, "DES"
            invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
    """

    private fun run(vararg classes: String) =
        DexIndexer.build(DexBuilder.dex(*classes), "classes.dex").let { idx ->
            SinkRules(FakeContext.BUNDLED_THRESHOLDS.android, Attribution.of(idx)).findings(idx.callSites).filterIsInstance<AlgorithmUse>()
        }

    private fun method(name: String, body: String, static: Boolean = true, registers: Int = 4) = """
        .method public ${if (static) "static " else ""}$name()V
            .registers $registers
            ${body.trimIndent().lines().joinToString("\n            ")}
        .end method
    """

    private fun klass(name: String, vararg methods: String, extra: String = "") = """
        .class public $name
        .super Ljava/lang/Object;
        $extra
        ${methods.joinToString("\n")}
    """

    @Test
    fun `a lambda class body calling Cipher getInstance is attributed to the enclosing method`() {
        val lambda = "Lcom/bank/Login\$\$ExternalSyntheticLambda0;"
        val f = run(
            klass(lambda, method("<init>", "invoke-direct {p0}, Ljava/lang/Object;-><init>()V\nreturn-void", static = false), method("run", "$cipherCall\nreturn-void", static = false)),
            klass(
                "Lcom/bank/Login;",
                method("go", "new-instance v1, $lambda\ninvoke-direct {v1}, $lambda-><init>()V\nreturn-void"),
            ),
        ).single()
        assertEquals("Lcom/bank/Login;->go()V", f.loc.symbol)
        assertEquals(0L, f.loc.offset, "the new-instance in go()")
        assertEquals(OwnerHint.CodePackage("com.bank.Login"), f.componentHint)
    }

    @Test
    fun `an anonymous class follows its EnclosingMethod annotation`() {
        val anon = "Lcom/bank/Pay\$1;"
        val f = run(
            klass(
                anon, method("run", "$cipherCall\nreturn-void", static = false),
                extra = """
                .annotation system Ldalvik/annotation/EnclosingMethod;
                    value = Lcom/bank/Pay;->start()V
                .end annotation
                """,
            ),
            klass("Lcom/bank/Pay;", method("start", "return-void")),
        ).single()
        assertEquals("Lcom/bank/Pay;->start()V" to OwnerHint.CodePackage("com.bank.Pay"), f.loc.symbol to f.componentHint)
    }

    @Test
    fun `an outline helper gives one finding per caller, and lambda bodies follow their callers`() {
        val outline = "Lcom/bank/A\$\$ExternalSyntheticOutline0;"
        val f = run(
            klass(outline, method("m0", "$cipherCall\nreturn-void")),
            klass(
                "Lcom/bank/A;",
                method("one", "invoke-static {}, $outline->m0()V\nreturn-void"),
                method("two", "nop\ninvoke-static {}, $outline->m0()V\nreturn-void"),
                method("lambda\$three\$0", "$cipherCall\nreturn-void"),
                method("three", "invoke-static {}, Lcom/bank/A;->lambda\$three\$0()V\nreturn-void"),
            ),
        )
        assertEquals(listOf("Lcom/bank/A;->one()V", "Lcom/bank/A;->three()V", "Lcom/bank/A;->two()V"), f.map { it.loc.symbol })
    }

    /** The TRI01-1 probe: an R8-merged lambda class that dispatches on `$r8$classId`. */
    private fun mergedLambda(name: String, idParamFirst: Boolean = true, sinkInDefault: Boolean = false): String {
        val ctor = if (idParamFirst) "(ILjava/lang/Object;)V" else "(Ljava/lang/Object;I)V"
        val idReg = if (idParamFirst) "p1" else "p2"
        val sink = "const-string v1, \"AES/GCM/NoPadding\"\n            invoke-static {v1}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;"
        val other = "invoke-virtual {p0}, Ljava/lang/Object;->hashCode()I"
        return """
        .class public final $name
        .super Ljava/lang/Object;
        .implements Ljava/lang/Runnable;
        .field public final synthetic ${'$'}r8${'$'}classId:I
        .field public final synthetic f${'$'}0:Ljava/lang/Object;
        .method public synthetic constructor <init>$ctor
            .registers 3
            iput $idReg, p0, $name->${'$'}r8${'$'}classId:I
            invoke-direct {p0}, Ljava/lang/Object;-><init>()V
            return-void
        .end method
        .method public final run()V
            .registers 3
            iget v0, p0, $name->${'$'}r8${'$'}classId:I
            packed-switch v0, :pswitch_data
            ${if (sinkInDefault) sink else other}
            return-void
            :pswitch_0
            ${if (sinkInDefault) other else sink}
            return-void
            :pswitch_1
            invoke-virtual {p0}, Ljava/lang/Object;->toString()Ljava/lang/String;
            return-void
            :pswitch_data
            .packed-switch 0x0
                :pswitch_0
                :pswitch_1
            .end packed-switch
        .end method
        """
    }

    private fun creator(cls: String, lambda: String, id: Int, idParamFirst: Boolean = true) = klass(
        cls,
        method(
            "make",
            if (idParamFirst) "new-instance v0, $lambda\nconst/4 v1, $id\ninvoke-direct {v0, v1, v2}, $lambda-><init>(ILjava/lang/Object;)V\nreturn-void"
            else "new-instance v0, $lambda\nconst/4 v1, $id\ninvoke-direct {v0, v2, v1}, $lambda-><init>(Ljava/lang/Object;I)V\nreturn-void",
        ),
    )

    @Test
    fun `a sink in one class-id branch of an R8-merged lambda goes only to the creator with that id, once`() {
        val lambda = "LL\$\$ExternalSyntheticLambda0;"
        val f = run(mergedLambda(lambda), creator("LA;", lambda, 0), creator("LB;", lambda, 1))
        assertEquals(listOf("LA;->make()V" to 0L), f.map { it.loc.symbol to it.loc.offset })
        assertEquals(ArgValue.Const("AES/GCM/NoPadding"), f.single().rawAlgorithm)
    }

    @Test
    fun `the class id may be any constructor parameter of a merged dollar-number class`() {
        val lambda = "Lcom/x/Foo\$2;"
        val f = run(mergedLambda(lambda, idParamFirst = false), creator("LA;", lambda, 1, false), creator("LB;", lambda, 0, false), creator("LC;", lambda, 7, false))
        assertEquals(listOf("LB;->make()V"), f.map { it.loc.symbol })
    }

    @Test
    fun `a sink in a merged class method without a class-id switch stays where the code is (horizontal merging)`() {
        val merged = "Landroidx/fragment/app/Fragment\$7;"
        val cls = mergedLambda(merged).replace(
            ".method public final run()V",
            """
            .method public final generateKey()V
                .registers 3
                const-string v1, "AES"
                invoke-static {v1}, Ljavax/crypto/KeyGenerator;->getInstance(Ljava/lang/String;)Ljavax/crypto/KeyGenerator;
                return-void
            .end method
            .method public final run()V
            """.trimIndent(),
        )
        val f = run(cls, creator("LA;", merged, 0), creator("LB;", merged, 1)).filter { it.sinkApi == "KeyGenerator.getInstance" }
        assertEquals(listOf("$merged->generateKey()V"), f.map { it.loc.symbol })
    }

    @Test
    fun `a sink on the default path goes to the creators whose id has no case`() {
        val lambda = "LL\$\$ExternalSyntheticLambda0;"
        val f = run(mergedLambda(lambda, sinkInDefault = true), creator("LA;", lambda, 0), creator("LB;", lambda, 1), creator("LC;", lambda, 2))
        assertEquals(listOf("LC;->make()V"), f.map { it.loc.symbol })
    }

    @Test
    fun `a class id that is not a constant in the same block keeps the creator`() {
        val lambda = "LL\$\$ExternalSyntheticLambda0;"
        val unknown = klass(
            "LD;",
            method(
                "make",
                "const/4 v1, 1\nif-eqz v3, :join\nconst/4 v1, 0\n:join\nnew-instance v0, $lambda\ninvoke-direct {v0, v1, v2}, $lambda-><init>(ILjava/lang/Object;)V\nreturn-void",
            ),
        )
        val f = run(mergedLambda(lambda), creator("LB;", lambda, 1), unknown)
        assertEquals(listOf("LD;->make()V"), f.map { it.loc.symbol })
    }

    @Test
    fun `component hints strip synthetic and inner-class suffixes`() {
        assertEquals("com.x.Foo", Attribution.hint("Lcom/x/Foo\$-CC;->m()V"))
        assertEquals("com.x.Foo", Attribution.hint("Lcom/x/Foo\$WhenMappings;->m()V"))
        assertEquals("com.x.Foo", Attribution.hint("Lcom/x/Foo\$Companion;->m()V"))
        assertEquals("com.x.Foo", Attribution.hint("Lcom/x/Foo\$\$ExternalSyntheticApiModelOutline3;->m()V"))
        assertEquals("com.x.Foo", Attribution.hint("Lcom/x/-\$\$Lambda\$Foo\$abc;->run()V"))
        assertEquals("Foo", Attribution.hint("LFoo;->m()V"))
    }
}
