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

/** C17: a key size, curve or Keystore setting is reported only if the method leaves one possible value. */
class TwoCallsTest {
    private val notes = mutableListOf<String>()

    private fun findings(vararg body: String): List<RawFinding> {
        val code = (body.toList() + "return-void").joinToString("\n")
        val idx = DexIndexer.build(DexBuilder.dex(DexBuilder.cls("Lcom/bank/K;", body = code, registers = 12)), "classes.dex")
        notes.clear()
        return SinkRules(FakeContext.BUNDLED_THRESHOLDS.android, Attribution.of(idx)) { notes += "${it.what}. Check this place: ${it.place}" }.findings(idx.callSites)
    }

    private fun gen(alg: String, provider: String? = null): String {
        val s = "Ljava/lang/String;"
        val get = if (provider == null) "{v0}, Ljava/security/KeyPairGenerator;->getInstance($s)" else "{v0, v2}, Ljava/security/KeyPairGenerator;->getInstance($s$s)"
        return "const-string v0, \"$alg\"\nconst-string v2, \"$provider\"\ninvoke-static ${get}Ljava/security/KeyPairGenerator;\nmove-result-object v1"
    }

    private fun size(n: Int) = "const/16 v3, $n\ninvoke-virtual {v1, v3}, Ljava/security/KeyPairGenerator;->initialize(I)V"

    private val runtimeSize = "invoke-virtual {v1, v10}, Ljava/security/KeyPairGenerator;->initialize(I)V"

    private val initSpec = "invoke-virtual {v1, v4}, Ljava/security/KeyPairGenerator;->initialize(Ljava/security/spec/AlgorithmParameterSpec;)V"

    private fun ecSpec(curve: String) = """
        new-instance v4, Ljava/security/spec/ECGenParameterSpec;
        const-string v5, "$curve"
        invoke-direct {v4, v5}, Ljava/security/spec/ECGenParameterSpec;-><init>(Ljava/lang/String;)V
    """.trimIndent()

    private fun rsaSpec(n: Int) = """
        new-instance v4, Ljava/security/spec/RSAKeyGenParameterSpec;
        const/16 v5, $n
        invoke-direct {v4, v5, v10}, Ljava/security/spec/RSAKeyGenParameterSpec;-><init>(ILjava/math/BigInteger;)V
    """.trimIndent()

    private val generate = "invoke-virtual {v1}, Ljava/security/KeyPairGenerator;->generateKeyPair()Ljava/security/KeyPair;"

    private fun either(a: String, b: String) = "if-eqz v9, :other\n$a\ngoto :join\n:other\n$b\n:join"

    private fun maybe(a: String) = "if-eqz v9, :join\n$a\n:join"

    private fun params(vararg body: String) = findings(*body).filterIsInstance<AlgorithmUse>().single().params

    private fun sized(vararg body: String) = params(*body).let { it["keySize"] to it["keySizeSource"] }

    private val unknown = ArgValue.Runtime to null

    /** F02a: more than one possible RSA size is a list, and there is no `keySize`. */
    private fun listed(vararg body: String) = params(*body).let { assertEquals(null, it["keySize"]); it["keySizes"] }

    private fun c(v: Any) = ArgValue.Const(v.toString())

    @Test
    fun `initialize 1024 then maybe 4096 is not RSA-4096`() =
        assertEquals(c("1024,4096"), listed(gen("RSA"), size(1024), maybe(size(4096)), generate))

    @Test
    fun `a curve in each branch is not determined`() {
        val p = params(gen("EC"), either("${ecSpec("secp192r1")}\n$initSpec", "${ecSpec("secp384r1")}\n$initSpec"))
        assertEquals(ArgValue.Runtime, p["curve"])
        assertEquals(null, p["keySize"])
    }

    @Test
    fun `the same size or curve twice is unchanged`() {
        assertEquals(c(2048) to null, sized(gen("RSA"), size(2048), maybe(size(2048)), generate))
        assertEquals(c("secp256r1"), params(gen("EC"), either("${ecSpec("secp256r1")}\n$initSpec", "${ecSpec("secp256r1")}\n$initSpec"))["curve"])
    }

    @Test
    fun `generate then initialize again is not determined`() =
        assertEquals(c("1024,4096"), listed(gen("RSA"), size(1024), generate, size(4096), generate))

    @Test
    fun `int and spec mixed`() {
        assertEquals(c(2048) to null, sized(gen("RSA"), size(2048), rsaSpec(2048), initSpec))
        assertEquals(c("2048,4096"), listed(gen("RSA"), size(2048), rsaSpec(4096), initSpec))
        val p = params(gen("EC"), size(256), ecSpec("secp384r1"), initSpec)
        assertEquals(ArgValue.Runtime to ArgValue.Runtime, p["keySize"] to p["curve"])
    }

    @Test
    fun `a second call that cannot be read is named in the list`() {
        assertEquals(c("2048,unknown"), listed(gen("RSA"), size(2048), maybe(runtimeSize), generate))
        assertEquals(c("2048,unknown"), listed(gen("RSA"), size(2048), maybe("move-object v4, v10\n$initSpec"), generate))
    }

    private val builder = """
        new-instance v6, Landroid/security/keystore/KeyGenParameterSpec${'$'}Builder;
        const-string v7, "alias"
        const/4 v8, 0x4
        invoke-direct {v6, v7, v8}, Landroid/security/keystore/KeyGenParameterSpec${'$'}Builder;-><init>(Ljava/lang/String;I)V
    """.trimIndent()

    private val b = "Landroid/security/keystore/KeyGenParameterSpec\$Builder;"

    private fun keySize(n: Int) = "const/16 v3, $n\ninvoke-virtual {v6, v3}, $b->setKeySize(I)$b"

    private fun modes(setter: String, value: String) = """
        const/4 v3, 0x1
        new-array v5, v3, [Ljava/lang/String;
        const/4 v3, 0x0
        const-string v11, "$value"
        aput-object v11, v5, v3
        invoke-virtual {v6, v5}, $b->$setter([Ljava/lang/String;)$b
    """.trimIndent()

    private fun flag(setter: String, v: Int) = "const/4 v3, $v\ninvoke-virtual {v6, v3}, $b->$setter(Z)$b"

    private val build = "invoke-virtual {v6}, $b->build()Landroid/security/keystore/KeyGenParameterSpec;\nmove-result-object v4"

    private fun keystore(alg: String, vararg setters: String): Pair<KeyTemplateFound, AlgorithmUse> {
        val all = findings(builder, *setters, build, gen(alg, "AndroidKeyStore"), initSpec)
        return all.filterIsInstance<KeyTemplateFound>().single() to all.filterIsInstance<AlgorithmUse>().single()
    }

    @Test
    fun `a Keystore builder with two sizes has no size, and every mode, padding and digest`() {
        val (t, a) = keystore(
            "RSA",
            either(
                listOf(keySize(2048), modes("setBlockModes", "ECB"), modes("setEncryptionPaddings", "PKCS1Padding"), modes("setDigests", "SHA-1")).joinToString("\n"),
                listOf(keySize(4096), modes("setBlockModes", "GCM"), modes("setEncryptionPaddings", "OAEPPadding"), modes("setDigests", "SHA-256")).joinToString("\n"),
            ),
        )
        assertEquals(null to "unknown", t.props.size to t.props.sizeSource)
        assertEquals(listOf("ECB", "GCM"), t.props.blockModes)
        assertEquals(listOf("OAEPPadding", "PKCS1Padding"), t.props.paddings)
        assertEquals(listOf("SHA-1", "SHA-256"), t.props.digests)
        assertEquals(c("2048,4096") to null, a.params["keySizes"] to a.params["keySize"])
        assertEquals(listOf("2048", "4096"), t.sizes)
    }

    @Test
    fun `a Keystore size that cannot be read is not the platform default`() {
        val (t, a) = keystore("RSA", "invoke-virtual {v6, v10}, $b->setKeySize(I)$b")
        assertEquals(null to "unknown", t.props.size to t.props.sizeSource)
        assertEquals(unknown, a.params["keySize"] to a.params["keySizeSource"])
    }

    @Test
    fun `the same Keystore size twice is unchanged`() {
        val (t, a) = keystore("RSA", keySize(3072), maybe(keySize(3072)))
        assertEquals(3072 to "observed", t.props.size to t.props.sizeSource)
        assertEquals(c(3072) to c("observed"), a.params["keySize"] to a.params["keySizeSource"])
    }

    @Test
    fun `two Keystore curves are not determined and get no default size`() {
        val set = "invoke-virtual {v6, v4}, $b->setAlgorithmParameterSpec(Ljava/security/spec/AlgorithmParameterSpec;)$b"
        val (t, a) = keystore("EC", either("${ecSpec("secp192r1")}\n$set", "${ecSpec("secp384r1")}\n$set"))
        assertEquals(null to "unknown", t.props.size to t.props.sizeSource)
        assertEquals(ArgValue.Runtime to null, a.params["curve"] to a.params["keySize"])
    }

    @Test
    fun `Keystore yes and no in two branches is not known`() {
        val (t, _) = keystore(
            "RSA",
            either(
                listOf(flag("setIsStrongBoxBacked", 1), flag("setUserAuthenticationRequired", 1), flag("setUnlockedDeviceRequired", 1)).joinToString("\n"),
                listOf(flag("setIsStrongBoxBacked", 0), flag("setUserAuthenticationRequired", 0), flag("setUnlockedDeviceRequired", 0)).joinToString("\n"),
            ),
        )
        assertEquals(listOf(null, null, null), listOf(t.props.strongBox, t.props.userAuthRequired, t.props.unlockedDeviceRequired))
    }

    private fun note(what: String, end: String = "") =
        "The code can use more than one $what; the scan cannot tell which one is used$end. Check this place: com.bank.K.m"

    @Test
    fun `2048 then 1024 in a branch names both sizes`() {
        assertEquals(c("1024,2048"), listed(gen("RSA"), size(2048), maybe(size(1024)), generate))
        assertEquals(listOf(note("RSA key size (1024, 2048)")), notes)
    }

    @Test
    fun `1024 then 4096 in a branch names both sizes`() {
        assertEquals(c("1024,4096"), listed(gen("RSA"), size(1024), maybe(size(4096)), generate))
        assertEquals(listOf(note("RSA key size (1024, 4096)")), notes)
    }

    @Test
    fun `1024 or 512 is a list, from two calls or from one`() {
        assertEquals(c("512,1024"), listed(gen("RSA"), either(size(1024), size(512)), generate))
        assertEquals(listOf(note("RSA key size (512, 1024)", ", but all are below 2048 bits")), notes)
        val join = "const/16 v3, 1024\nif-eqz v9, :j\nconst/16 v3, 512\n:j\ninvoke-virtual {v1, v3}, Ljava/security/KeyPairGenerator;->initialize(I)V"
        assertEquals(c("512,1024"), listed(gen("RSA"), join, generate), "one call, two values")
        assertEquals(listOf(note("RSA key size (512, 1024)", ", but all are below 2048 bits")), notes)
    }

    @Test
    fun `2048 or a size that cannot be read says so`() {
        assertEquals(c("2048,unknown"), listed(gen("RSA"), size(2048), maybe(runtimeSize), generate))
        assertEquals(listOf(note("RSA key size (2048, and one that cannot be read)")), notes)
    }

    @Test
    fun `no note for one value or the same value twice`() {
        sized(gen("RSA"), size(1024), maybe(size(1024)), generate)
        assertEquals(emptyList(), notes)
        sized(gen("RSA"), runtimeSize, generate)
        assertEquals(emptyList(), notes)
    }

    @Test
    fun `two curves and two Keystore sizes are named`() {
        params(gen("EC"), either("${ecSpec("secp192r1")}\n$initSpec", "${ecSpec("secp384r1")}\n$initSpec"))
        assertEquals(listOf(note("EC curve (secp192r1, secp384r1)")), notes)
        keystore("RSA", keySize(2048), maybe(keySize(4096)))
        // Said for the template and for the generator that takes it; the DEX analyzer keeps one note.
        assertEquals(listOf(note("RSA key size (2048, 4096)")), notes.distinct())
    }

    private val setSpec = "invoke-virtual {v6, v4}, $b->setAlgorithmParameterSpec(Ljava/security/spec/AlgorithmParameterSpec;)$b"

    private fun specSizes(vararg setters: String) = keystore("RSA", *setters).let { (t, a) ->
        listOf(t.props.size, t.props.sizeSource, a.params["keySize"], a.params["keySizeSource"])
    }

    private fun observed(n: Int) = listOf(n, "observed", c(n), c("observed"))

    private val noSize = listOf(null, "unknown", ArgValue.Runtime, null)

    @Test
    fun `the size of a Keystore RSA spec is the key size`() {
        assertEquals(observed(1024), specSizes(rsaSpec(1024), setSpec))
        assertEquals(observed(4096), specSizes(rsaSpec(4096), setSpec))
    }

    @Test
    fun `a Keystore RSA spec that cannot be read gets no platform default`() {
        assertEquals(noSize, specSizes("move-object v4, v10", setSpec))
        val runtime = "new-instance v4, Ljava/security/spec/RSAKeyGenParameterSpec;\n" +
            "invoke-direct {v4, v10, v11}, Ljava/security/spec/RSAKeyGenParameterSpec;-><init>(ILjava/math/BigInteger;)V"
        assertEquals(noSize, specSizes(runtime, setSpec))
    }

    /** C17 review: the size of a readable spec counts next to `setKeySize`. */
    @Test
    fun `setKeySize and a Keystore spec of another size are both kept`() {
        val (t, a) = keystore("RSA", either(keySize(2048), "${rsaSpec(1024)}\n$setSpec"))
        assertEquals(listOf("1024", "2048") to null, t.sizes to t.props.size)
        assertEquals(c("1024,2048") to null, a.params["keySizes"] to a.params["keySize"])
        assertEquals(listOf(note("RSA key size (1024, 2048)")), notes.distinct())
    }

    @Test
    fun `two weak Keystore sizes are a list`() {
        val (t, a) = keystore("RSA", keySize(1024), maybe(keySize(512)))
        assertEquals(listOf("512", "1024") to null, t.sizes to t.props.size)
        assertEquals(c("512,1024"), a.params["keySizes"])
        assertEquals(listOf(note("RSA key size (512, 1024)", ", but all are below 2048 bits")), notes.distinct())
    }
}
