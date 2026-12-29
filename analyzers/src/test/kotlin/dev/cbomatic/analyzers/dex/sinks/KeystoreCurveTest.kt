package dev.cbomatic.analyzers.dex.sinks

import dev.cbomatic.analyzers.dex.DexIndexer
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.KeyTemplateFound
import dev.cbomatic.fixtures.android.DexBuilder
import dev.cbomatic.fixtures.android.FakeContext
import kotlin.test.Test
import kotlin.test.assertEquals

/** F02f: a Keystore EC key takes curve and size from its spec; the platform default needs neither size nor spec. */
class KeystoreCurveTest {
    private val kpg = "Ljava/security/KeyPairGenerator;"
    private val spec = "Ljava/security/spec/AlgorithmParameterSpec;"
    private val b = "Landroid/security/keystore/KeyGenParameterSpec\$Builder;"
    private val setSpec = "invoke-virtual {v6, v4}, $b->setAlgorithmParameterSpec($spec)$b"

    private fun ec(curve: String) = "new-instance v4, Ljava/security/spec/ECGenParameterSpec;\nconst-string v5, \"$curve\"\n" +
        "invoke-direct {v4, v5}, Ljava/security/spec/ECGenParameterSpec;-><init>(Ljava/lang/String;)V"

    private val unreadableName = "new-instance v4, Ljava/security/spec/ECGenParameterSpec;\n" +
        "invoke-direct {v4, v10}, Ljava/security/spec/ECGenParameterSpec;-><init>(Ljava/lang/String;)V"

    private fun size(n: Int) = "const/16 v3, $n\ninvoke-virtual {v6, v3}, $b->setKeySize(I)$b"

    /** One Keystore builder with [setters], built and passed to a generator for [alg]. */
    private fun keystore(vararg setters: String, alg: String = "EC"): Pair<KeyTemplateFound, AlgorithmUse> {
        val s = "Ljava/lang/String;"
        val body = listOf(
            "new-instance v6, $b\nconst-string v7, \"alias\"\nconst/4 v8, 0x4\ninvoke-direct {v6, v7, v8}, $b-><init>(${s}I)V",
            *setters,
            "invoke-virtual {v6}, $b->build()Landroid/security/keystore/KeyGenParameterSpec;\nmove-result-object v9",
            "const-string v0, \"$alg\"\nconst-string v2, \"AndroidKeyStore\"\ninvoke-static {v0, v2}, $kpg->getInstance($s$s)$kpg\nmove-result-object v1",
            "invoke-virtual {v1, v9}, $kpg->initialize($spec)V",
            "return-void",
        ).joinToString("\n")
        val idx = DexIndexer.build(DexBuilder.dex(DexBuilder.cls("Lcom/bank/K;", body = body, registers = 14)), "classes.dex", Long.MAX_VALUE)
        val all = SinkRules(FakeContext.BUNDLED_THRESHOLDS.android, Attribution.of(idx)).findings(idx.callSites)
        return all.filterIsInstance<KeyTemplateFound>().single() to all.filterIsInstance<AlgorithmUse>().single()
    }

    private fun c(v: Any) = ArgValue.Const(v.toString())

    private fun check(found: Pair<KeyTemplateFound, AlgorithmUse>, curve: ArgValue?, size: Int?, source: String?, templateCurve: String?) {
        val (t, a) = found
        assertEquals(curve, a.params["curve"], "curve")
        assertEquals(size?.let { c(it) } to source?.let { c(it) }, a.params["keySize"] to a.params["keySizeSource"], "size")
        assertEquals(templateCurve, t.curve, "template curve")
        assertEquals(size to (if (size == null) "unknown" else source), t.props.size to t.props.sizeSource, "template size")
    }

    @Test
    fun `secp384r1 gives its curve and no default size`() =
        check(keystore("${ec("secp384r1")}\n$setSpec"), c("secp384r1"), null, "observed", "secp384r1")

    @Test
    fun `secp256r1 gives its curve, marked as observed`() =
        check(keystore("${ec("secp256r1")}\n$setSpec"), c("secp256r1"), null, "observed", "secp256r1")

    @Test
    fun `ed25519 gives no size`() = check(keystore("${ec("ed25519")}\n$setSpec"), c("ed25519"), null, "observed", "ed25519")

    @Test
    fun `a spec that is a parameter is not determined`() =
        check(keystore("move-object v4, v10\n$setSpec"), null, null, null, null)

    @Test
    fun `a curve name that cannot be read is not determined`() =
        check(keystore("$unreadableName\n$setSpec"), ArgValue.Runtime, null, null, null)

    @Test
    fun `no spec and no size keeps the platform default`() = check(keystore(), null, 256, "default", null)

    @Test
    fun `setKeySize counts without a spec and next to one that cannot be read`() {
        check(keystore(size(384)), null, 384, "observed", null)
        check(keystore(size(384), "move-object v4, v10\n$setSpec"), null, 384, "observed", null)
    }

    @Test
    fun `a curve next to setKeySize goes to the engine with both`() =
        check(keystore(size(256), "${ec("secp384r1")}\n$setSpec"), c("secp384r1"), 256, "observed", "secp384r1")

    @Test
    fun `an algorithm that is not EC gets no template curve`() {
        val (t, _) = keystore("${ec("secp384r1")}\n$setSpec", alg = "XDH")
        assertEquals(null, t.curve)
    }

    @Test
    fun `secp521r1 gives its curve, also for a lower-case ec`() {
        for (alg in listOf("EC", "ec")) check(keystore("${ec("secp521r1")}\n$setSpec", alg = alg), c("secp521r1"), null, "observed", "secp521r1")
    }

    @Test
    fun `setKeySize counts next to a curve name that cannot be read`() =
        check(keystore(size(384), "$unreadableName\n$setSpec"), ArgValue.Runtime, 384, "observed", null)

    @Test
    fun `setKeySize 256 next to a spec that cannot be read names no curve`() {
        for (unread in listOf(unreadableName, "move-object v4, v10")) {
            val found = keystore(size(256), "$unread\n$setSpec")
            check(found, ArgValue.Runtime, 256, "observed", null)
            assertEquals(true, found.first.curveUnread)
        }
        assertEquals(listOf(false, false), listOf(keystore(size(256)), keystore("${ec("secp256r1")}\n$setSpec")).map { it.first.curveUnread })
    }

    @Test
    fun `two curves chosen by a branch give the template no curve`() {
        val either = "if-eqz v9, :o\n${ec("secp192r1")}\ngoto :j\n:o\n${ec("secp384r1")}\n:j"
        check(keystore("$either\n$setSpec"), ArgValue.Runtime, null, null, null)
    }
}
