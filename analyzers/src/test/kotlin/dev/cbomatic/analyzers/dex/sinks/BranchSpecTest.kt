package dev.cbomatic.analyzers.dex.sinks

import dev.cbomatic.analyzers.dex.DexIndexer
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.KeyTemplateFound
import dev.cbomatic.api.RawFinding
import dev.cbomatic.fixtures.android.DexBuilder
import dev.cbomatic.fixtures.android.FakeContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** F02g: a key spec or RSA size chosen by a branch is never lost. Registers: v1 generator, v4 spec, v9 condition, v10 unknown. */
class BranchSpecTest {
    private val notes = mutableListOf<SinkRules.Uncertain>()
    private val kpg = "Ljava/security/KeyPairGenerator;"
    private val spec = "Ljava/security/spec/AlgorithmParameterSpec;"
    private val b = "Landroid/security/keystore/KeyGenParameterSpec\$Builder;"

    private fun findings(body: List<String>, steps: Long = Long.MAX_VALUE): List<RawFinding> {
        val code = (body + "return-void").joinToString("\n")
        val idx = DexIndexer.build(DexBuilder.dex(DexBuilder.cls("Lcom/bank/K;", body = code, registers = 14)), "classes.dex", steps)
        notes.clear()
        return SinkRules(FakeContext.BUNDLED_THRESHOLDS.android, Attribution.of(idx)) { notes += it }.findings(idx.callSites)
    }

    private fun gen(alg: String, reg: String = "v1", provider: String? = null): String {
        val s = "Ljava/lang/String;"
        val get = if (provider == null) "{v0}, $kpg->getInstance($s)" else "{v0, v2}, $kpg->getInstance($s$s)"
        return "const-string v0, \"$alg\"\nconst-string v2, \"$provider\"\ninvoke-static $get$kpg\nmove-result-object $reg"
    }

    private fun rsa(n: Int, reg: String = "v4") = "new-instance $reg, Ljava/security/spec/RSAKeyGenParameterSpec;\nconst/16 v5, $n\n" +
        "invoke-direct {$reg, v5, v10}, Ljava/security/spec/RSAKeyGenParameterSpec;-><init>(ILjava/math/BigInteger;)V"

    private fun ec(curve: String) = "new-instance v4, Ljava/security/spec/ECGenParameterSpec;\nconst-string v5, \"$curve\"\n" +
        "invoke-direct {v4, v5}, Ljava/security/spec/ECGenParameterSpec;-><init>(Ljava/lang/String;)V"

    private fun init(gen: String = "v1", reg: String = "v4") = "invoke-virtual {$gen, $reg}, $kpg->initialize($spec)V"

    private val initSize = "invoke-virtual {v1, v3}, $kpg->initialize(I)V"

    private fun either(a: String, b: String, tag: String = "a") = "if-eqz v9, :else_$tag\n$a\ngoto :join_$tag\n:else_$tag\n$b\n:join_$tag"

    private fun params(vararg body: String) = findings(body.toList()).filterIsInstance<AlgorithmUse>().single().params

    private fun c(v: Any) = ArgValue.Const(v.toString())

    private fun listed(vararg body: String): ArgValue? = params(*body).let {
        assertEquals(null, it["keySize"])
        it["keySizes"]
    }

    private val both = c("896,3072")

    private fun weakNotes() = notes.map { it.mayBeWeak to it.what.substringBefore(';') }

    // ---- RSA specs ------------------------------------------------------------------------------------------------

    @Test
    fun `two specs chosen by a branch are both listed`() {
        assertEquals(both, listed(gen("RSA"), either(rsa(896), rsa(3072)), init()))
        assertEquals(listOf(true to "The code can use more than one RSA key size (896, 3072)"), weakNotes())
    }

    @Test
    fun `a first spec that an if overwrites is still listed`() =
        assertEquals(both, listed(gen("RSA"), rsa(896), "if-eqz v9, :j", rsa(3072), ":j", init()))

    @Test
    fun `specs moved and cast between registers are followed`() {
        val move = "move-object v4, v6\ncheck-cast v4, Ljava/security/spec/RSAKeyGenParameterSpec;"
        assertEquals(both, listed(gen("RSA"), either(rsa(896, "v6"), rsa(3072, "v6")), move, init()))
    }

    @Test
    fun `a parameter or null on one path is named as unknown`() {
        for (other in listOf("move-object v4, v10", "const/4 v4, 0x0")) {
            assertEquals(c("3072,unknown"), listed(gen("RSA"), either(other, rsa(3072)), init()), other)
            assertEquals(listOf(false), notes.map { it.mayBeWeak })
        }
    }

    @Test
    fun `the same size on both paths stays one size`() {
        assertEquals(c(3072), params(gen("RSA"), either(rsa(3072), rsa(3072)), init())["keySize"])
        assertEquals(null, params(gen("RSA"), either(rsa(3072), rsa(3072)), init())["keySizes"])
        assertEquals(emptyList(), notes)
    }

    @Test
    fun `a switch with three specs lists three sizes`() {
        val switch = "packed-switch v9, :table\n${rsa(896)}\ngoto :j\n:one\n${rsa(2048)}\ngoto :j\n:two\n${rsa(3072)}\ngoto :j\n" +
            ":table\n.packed-switch 0x1\n:one\n:two\n.end packed-switch\n:j"
        assertEquals(c("896,2048,3072"), listed(gen("RSA"), switch, init()))
    }

    @Test
    fun `a spec made in a loop is listed with the one before the loop`() =
        assertEquals(both, listed(gen("RSA"), rsa(896), ":loop", "if-eqz v9, :out", rsa(3072), "goto :loop", ":out", init()))

    @Test
    fun `a spec of try and another of catch are both listed`() {
        val tryCatch = ":try_start\n${rsa(3072)}\n:try_end\n.catch Ljava/lang/Exception; {:try_start .. :try_end} :handler\ngoto :j\n" +
            ":handler\n${rsa(896)}\n:j"
        // The handler may also be entered before the first spec is complete.
        val sizes = listed(gen("RSA"), tryCatch, init()) as ArgValue.Const
        assertEquals("896,3072", sizes.v)
    }

    @Test
    fun `a spec register used for something else is not the spec`() {
        val reuse = "const-string v4, \"x\""
        assertEquals(c(3072), params(gen("RSA"), rsa(896), reuse, rsa(3072), init())["keySize"])
        val p = params(gen("RSA"), rsa(896), "move-object v4, v10", init())
        assertEquals(null to null, p["keySizes"] to (p["keySize"] as? ArgValue.Const))
    }

    @Test
    fun `two generators in one method do not mix`() {
        val uses = findings(
            listOf(gen("RSA"), gen("RSA", "v11"), either(rsa(896), rsa(3072)), init(), rsa(4096, "v6"), init("v11", "v6")),
        ).filterIsInstance<AlgorithmUse>()
        assertEquals(listOf(both, null), uses.map { it.params["keySizes"] })
        assertEquals(listOf(null, c(4096)), uses.map { it.params["keySize"] })
    }

    @Test
    fun `when the step budget runs out the last spec is never shown alone`() {
        val body = listOf(gen("RSA"), either(rsa(896), rsa(3072)), init())
        var failedClosed = 0
        for (steps in 1L..80L) {
            val p = findings(body, steps).filterIsInstance<AlgorithmUse>().single().params
            assertTrue((p["keySize"] as? ArgValue.Const) == null, "$steps steps: $p")
            if (p["keySizes"] == null) failedClosed++
        }
        assertTrue(failedClosed > 0)
    }

    @Test
    fun `above the limit the smallest sizes stay and the rest is unknown`() {
        val sizes = (0 until 24).map { 4000 - it * 100 }
        val keys = sizes.indices.joinToString("\n") { "const/16 v5, $it\nif-ne v9, v5, :n$it\n${rsa(sizes[it])}\ngoto :j\n:n$it" }
        val list = (listed(gen("RSA"), rsa(8192), keys, ":j", init()) as ArgValue.Const).v.split(',')
        assertTrue(list.first() == "1700" && list.last() == "unknown" && list.size <= 17, "$list")
    }

    // ---- int sizes ------------------------------------------------------------------------------------------------

    private val orUnknown = "move v3, v10\nif-eqz v9, :j\nconst/16 v3, 1024\n:j"

    @Test
    fun `1024 or something unknown is a list`() {
        assertEquals(c("1024,unknown"), listed(gen("RSA"), orUnknown, initSize))
        assertEquals(listOf(true), notes.map { it.mayBeWeak })
    }

    @Test
    fun `a size of zero is unknown`() =
        assertEquals(c("1024,unknown"), listed(gen("RSA"), "const/4 v3, 0x0\nif-eqz v9, :j\nconst/16 v3, 1024\n:j", "if-eqz v9, :k\nmove v3, v10\n:k", initSize))

    @Test
    fun `the int of an RSA spec or of setKeySize keeps the known number`() {
        val made = "new-instance v4, Ljava/security/spec/RSAKeyGenParameterSpec;\n$orUnknown\n" +
            "invoke-direct {v4, v3, v10}, Ljava/security/spec/RSAKeyGenParameterSpec;-><init>(ILjava/math/BigInteger;)V"
        assertEquals(c("1024,unknown"), listed(gen("RSA"), made, init()))
        val (t, a) = keystore("RSA", "$orUnknown\ninvoke-virtual {v6, v3}, $b->setKeySize(I)$b")
        assertEquals(listOf("1024", "unknown"), t.sizes)
        assertEquals(c("1024,unknown"), a.params["keySizes"])
    }

    @Test
    fun `an AES or EC int is as before`() =
        assertEquals(ArgValue.Runtime, params(gen("EC"), orUnknown, initSize)["keySize"])

    // ---- Keystore and EC ------------------------------------------------------------------------------------------

    private fun keystore(alg: String, setter: String): Pair<KeyTemplateFound, AlgorithmUse> {
        val builder = "new-instance v6, $b\nconst-string v7, \"alias\"\nconst/4 v8, 0x4\ninvoke-direct {v6, v7, v8}, $b-><init>(Ljava/lang/String;I)V"
        val build = "invoke-virtual {v6}, $b->build()Landroid/security/keystore/KeyGenParameterSpec;\nmove-result-object v4"
        val all = findings(listOf(builder, setter, build, gen(alg, provider = "AndroidKeyStore"), init()))
        return all.filterIsInstance<KeyTemplateFound>().single() to all.filterIsInstance<AlgorithmUse>().single()
    }

    private val set = "invoke-virtual {v6, v4}, $b->setAlgorithmParameterSpec($spec)$b"

    @Test
    fun `a Keystore builder with a spec chosen by a branch lists both sizes`() {
        val (t, a) = keystore("RSA", "${either(rsa(896), rsa(3072))}\n$set")
        assertEquals(null to "unknown", t.props.size to t.props.sizeSource)
        assertEquals(listOf("896", "3072"), t.sizes)
        assertEquals(both to null, a.params["keySizes"] to a.params["keySize"])
    }

    @Test
    fun `two curves for one call give no curve and are named`() {
        val p = params(gen("EC"), either(ec("secp192r1"), ec("secp384r1")), init())
        assertEquals(ArgValue.Runtime to null, p["curve"] to p["keySize"])
        assertEquals(listOf("The code can use more than one EC curve (secp192r1, secp384r1)"), notes.map { it.what.substringBefore(';') })
    }

    @Test
    fun `a curve or an unknown spec gives no curve, the same curve twice stays`() {
        val p = params(gen("EC"), either("move-object v4, v10", ec("secp384r1")), init())
        assertEquals(ArgValue.Runtime to null, p["curve"] to p["keySize"])
        assertEquals(1, notes.size)
        assertEquals(c("secp256r1"), params(gen("EC"), either(ec("secp256r1"), ec("secp256r1")), init())["curve"])
    }

    @Test
    fun `a Keystore curve chosen by a branch gets no size and no default`() {
        val (t, a) = keystore("EC", "${either(ec("secp192r1"), ec("secp384r1"))}\n$set")
        assertEquals(null to "unknown", t.props.size to t.props.sizeSource)
        assertEquals(ArgValue.Runtime to null, a.params["curve"] to a.params["keySize"])
    }

    // ---- curves that differ: no platform default --------------------------------------------------------------------

    /** Two Keystore `KeyGenParameterSpec`s in v11 and v12 with the given setters; [use] gets them to the generator. */
    private fun twoSpecs(first: String?, second: String?, use: String): Map<String, ArgValue> {
        fun made(curve: String?, reg: String) = "new-instance v6, $b\nconst-string v7, \"alias\"\nconst/4 v8, 0x4\n" +
            "invoke-direct {v6, v7, v8}, $b-><init>(Ljava/lang/String;I)V\n" + (curve?.let { "${ec(it)}\n$set\n" } ?: "") +
            "invoke-virtual {v6}, $b->build()Landroid/security/keystore/KeyGenParameterSpec;\nmove-result-object $reg"
        val all = findings(listOf(made(first, "v11"), made(second, "v12"), gen("EC", provider = "AndroidKeyStore"), use))
        // A template row must not take the default next to another curve either.
        assertEquals(emptyList(), all.filterIsInstance<KeyTemplateFound>().filter { it.props.size != null }.map { it.props.size })
        return all.filterIsInstance<AlgorithmUse>().single().params
    }

    private val chosen = "${either("move-object v4, v11", "move-object v4, v12", "u")}\n${init()}"

    @Test
    fun `Keystore specs with different curves give no size and no default`() {
        for ((first, second) in listOf("secp192r1" to "secp384r1", "secp256r1" to "secp384r1", null to "secp384r1")) {
            for (use in listOf(chosen, "${init("v1", "v11")}\n${init("v1", "v12")}")) {
                val p = twoSpecs(first, second, use)
                assertEquals(ArgValue.Runtime, p["curve"], "$first $second")
                assertEquals(null to null, p["keySize"] to p["keySizeSource"], "$first $second $use")
            }
        }
    }

    // ---- the limit and the budget ----------------------------------------------------------------------------------

    /** One of the values [blocks] put into v4, chosen by v9. */
    private fun oneOf(blocks: List<String>) =
        blocks.indices.joinToString("\n") { "const/16 v13, $it\nif-ne v9, v13, :n$it\n${blocks[it]}\ngoto :j\n:n$it" } + "\n:j"

    @Test
    fun `a weak Keystore builder among twenty is not cut`() {
        val builders = (0 until 20).map { i ->
            "new-instance v6, $b\nconst-string v7, \"a\"\nconst/4 v8, 0x4\ninvoke-direct {v6, v7, v8}, $b-><init>(Ljava/lang/String;I)V\n" +
                "const/16 v3, ${if (i == 5) 1024 else 3072}\ninvoke-virtual {v6, v3}, $b->setKeySize(I)$b\n" +
                "invoke-virtual {v6}, $b->build()Landroid/security/keystore/KeyGenParameterSpec;\nmove-result-object v4"
        }
        val all = findings(listOf(gen("RSA", provider = "AndroidKeyStore"), oneOf(builders), init()))
        val sizes = (all.filterIsInstance<AlgorithmUse>().single().params["keySizes"] as ArgValue.Const).v.split(',')
        assertTrue("1024" in sizes, "$sizes")
    }

    @Test
    fun `a spec that may be weak is not cut`() {
        val pair = "const/16 v5, 1536\nif-eqz v10, :w\nconst/16 v5, 1024\n:w\nnew-instance v4, Ljava/security/spec/RSAKeyGenParameterSpec;\n" +
            "invoke-direct {v4, v5, v10}, Ljava/security/spec/RSAKeyGenParameterSpec;-><init>(ILjava/math/BigInteger;)V"
        val sizes = (listed(gen("RSA"), oneOf((0 until 16).map { rsa(3000 + 8 * it) } + pair), init()) as ArgValue.Const).v.split(',')
        assertTrue("1024" in sizes && "1536" in sizes, "$sizes")
    }

    /** Where the budget leaves [key] of the only finding unproven, the method is reported, once. */
    private fun budgetIsReported(body: List<String>, proven: (Map<String, ArgValue>) -> Boolean) {
        val dex = DexBuilder.dex(DexBuilder.cls("Lcom/bank/K;", body = (body + "return-void").joinToString("\n"), registers = 14))
        var unproven = 0
        for (steps in 1L..80L) {
            var reported = 0
            val idx = DexIndexer.build(dex, "classes.dex", steps, { reported++ })
            val ok = proven(SinkRules(FakeContext.BUNDLED_THRESHOLDS.android).findings(idx.callSites).filterIsInstance<AlgorithmUse>().first { it.sinkApi.endsWith("getInstance") }.params)
            assertTrue(reported <= 1, "$steps steps: $reported reports")
            if (!ok) assertEquals(1, reported, "$steps steps")
            if (!ok) unproven++
        }
        assertTrue(unproven > 0)
    }

    @Test
    fun `a budget that ends in the spec pass is reported`() =
        budgetIsReported(listOf(gen("RSA"), rsa(1024), init())) { it["keySize"] == c(1024) }

    @Test
    fun `a budget that ends in the AES size pass is reported`() = budgetIsReported(
        listOf(
            "const-string v0, \"AES/GCM/NoPadding\"",
            "invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;\nmove-result-object v1",
            "const/16 v5, 16\nnew-array v3, v5, [B\nconst-string v7, \"AES\"\nnew-instance v2, Ljavax/crypto/spec/SecretKeySpec;",
            "invoke-direct {v2, v3, v7}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V",
            "const/4 v4, 0x1\ninvoke-virtual {v1, v4, v2}, Ljavax/crypto/Cipher;->init(ILjava/security/Key;)V",
        ),
    ) { it["keySize"] == c(128) }

    // ---- cost -----------------------------------------------------------------------------------------------------

    /** 240 registers rewritten with negative constants in one `try` that 40 catch types send to the same handler. */
    @Test
    fun `a hostile method with many values per register is cheap`() {
        val rewrites = (0 until 30).joinToString("\n") { round -> (16 until 256).joinToString("\n") { "const/16 v$it, -${round * 300 + it}" } }
        val catches = (0 until 40).joinToString("\n") { ".catch Ljava/lang/E$it; {:s .. :e} :h" }
        val body = "${gen("RSA")}\n:s\n$rewrites\n:e\n$catches\nreturn-void\n:h\n${init("v1", "v4")}\nreturn-void"
        val dex = DexBuilder.dex(DexBuilder.cls("Lcom/bank/K;", body = body, registers = 256))
        val start = System.nanoTime()
        DexIndexer.build(dex, "classes.dex", 1_000_000)
        val millis = (System.nanoTime() - start) / 1_000_000
        println("hostile method: $millis ms")
        assertTrue(millis < 10_000, "$millis ms")
    }

    /** F02h: one builder with n `setKeySize` calls whose spec goes to n `initialize` calls. */
    private fun oftenUsedBuilder(sizes: List<Int>): Pair<List<String>, Long> {
        val body = listOf(
            gen("RSA", provider = "AndroidKeyStore"),
            "new-instance v6, $b\nconst-string v7, \"alias\"\nconst/4 v8, 0x4\ninvoke-direct {v6, v7, v8}, $b-><init>(Ljava/lang/String;I)V",
        ) + sizes.map { "const/16 v3, $it\ninvoke-virtual {v6, v3}, $b->setKeySize(I)$b" } +
            "invoke-virtual {v6}, $b->build()Landroid/security/keystore/KeyGenParameterSpec;\nmove-result-object v4" +
            List(sizes.size) { init() }
        val start = System.nanoTime()
        val all = findings(body)
        val millis = (System.nanoTime() - start) / 1_000_000
        println("builder used ${sizes.size} times: $millis ms")
        val use = all.filterIsInstance<AlgorithmUse>().single()
        return (use.params["keySizes"] as ArgValue.Const).v.split(',') to millis
    }

    private val manySizes = List(4000) { 2048 + it }

    @Test
    fun `one builder used very often is cheap`() {
        val (listed, millis) = oftenUsedBuilder(manySizes)
        assertEquals((2048..2055).map { "$it" } + (6040..6047).map { "$it" }, listed)
        assertTrue(millis < 10_000, "$millis ms")
    }

    @Test
    fun `a weak size among very many is still reported`() {
        val (listed, _) = oftenUsedBuilder(manySizes.mapIndexed { i, n -> if (i == 2000) 1024 else n })
        assertEquals("1024", listed.first())
        assertEquals(16, listed.size)
        assertTrue(notes.any { it.mayBeWeak })
    }

    /** n Keystore builders on one generator: the work grows with n, not with n times n times n (800 took 33 s). */
    @Test
    fun `many Keystore builders on one generator are cheap`() {
        fun builder(curve: String) = "new-instance v6, $b\nconst-string v7, \"alias\"\nconst/4 v8, 0x4\n" +
            "invoke-direct {v6, v7, v8}, $b-><init>(Ljava/lang/String;I)V\n" + ec(curve) + "\n" +
            "invoke-virtual {v6, v4}, $b->setAlgorithmParameterSpec($spec)$b\n" +
            "invoke-virtual {v6}, $b->build()Landroid/security/keystore/KeyGenParameterSpec;\nmove-result-object v4\n" + init()
        val body = listOf(gen("EC", provider = "AndroidKeyStore")) + List(800) { builder(if (it % 2 == 0) "secp256r1" else "secp384r1") }
        val start = System.nanoTime()
        val keys = findings(body).filterIsInstance<KeyTemplateFound>()
        val millis = (System.nanoTime() - start) / 1_000_000
        assertEquals(800, keys.size)
        // The generator's calls name different curves: no key gets the platform's default size.
        assertEquals(setOf<Any?>(null), keys.map { it.props.size }.toSet())
        assertEquals(setOf<String?>("secp256r1", "secp384r1"), keys.map { it.curve }.toSet())
        assertTrue(millis < 10_000, "$millis ms")
    }
}
