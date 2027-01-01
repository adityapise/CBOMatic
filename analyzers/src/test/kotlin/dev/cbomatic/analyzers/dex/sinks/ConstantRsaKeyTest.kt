package dev.cbomatic.analyzers.dex.sinks

import dev.cbomatic.analyzers.dex.DexIndexer
import dev.cbomatic.analyzers.dex.DexTestSupport
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.KeyTemplateFound
import dev.cbomatic.api.PrivateKeyFound
import dev.cbomatic.api.RawFinding
import dev.cbomatic.fixtures.android.DexBuilder
import dev.cbomatic.fixtures.android.FakeContext
import java.security.KeyPairGenerator
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.DSAParameter
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers

/** F02c: RSA keys and sizes written in the app file. Registers: v9 condition, v10 and up are unknown. */
class ConstantRsaKeyTest {
    private val big = "Ljava/math/BigInteger;"
    private val pub = "Ljava/security/spec/RSAPublicKeySpec;"
    private val prv = "Ljava/security/spec/RSAPrivateKeySpec;"
    private val x509 = "Ljava/security/spec/X509EncodedKeySpec;"
    private val kf = "Ljava/security/KeyFactory;"
    private val kpg = "Ljava/security/KeyPairGenerator;"
    private val cipher = "Ljavax/crypto/Cipher;"
    private val sig = "Ljava/security/Signature;"
    private val s = "Ljava/lang/String;"
    private val old = "Landroid/security/KeyPairGeneratorSpec\$Builder;"
    private val new = "Landroid/security/keystore/KeyGenParameterSpec\$Builder;"

    private val n1024 = "c" + "7".repeat(254) + "1"
    private val n2048 = "c" + "7".repeat(510) + "1"
    private val secret = "5" + "9".repeat(254) + "3"

    private fun findings(vararg body: String): List<RawFinding> {
        val code = (body.toList() + "return-void").joinToString("\n")
        val idx = DexIndexer.build(DexBuilder.dex(DexBuilder.cls("Lcom/bank/K;", body = code, registers = 16)), "classes.dex", Long.MAX_VALUE)
        val reading = FakeContext().let { SinkRules.KeyReading(it.limits, it.budgets.asn1NodesPerObject) }
        return SinkRules(FakeContext.BUNDLED_THRESHOLDS.android, Attribution.of(idx), keys = reading) { notes += it }.findings(idx.callSites)
    }

    private val notes = mutableListOf<SinkRules.Uncertain>()

    private fun uses(vararg body: String) = findings(*body).filterIsInstance<AlgorithmUse>()

    private fun use(api: String, vararg body: String) = uses(*body).single { it.sinkApi == api }

    private fun c(v: Any) = ArgValue.Const(v.toString())

    private fun size(u: AlgorithmUse) = u.params["keySize"] to u.params["keySizes"]

    private fun either(a: String, b: String, tag: String = "a") = "if-eqz v9, :else_$tag\n$a\ngoto :join_$tag\n:else_$tag\n$b\n:join_$tag"

    private fun number(reg: String, hex: String, radix: Int = 16) =
        "new-instance $reg, $big\nconst-string v0, \"$hex\"\nconst/16 v1, $radix\ninvoke-direct {$reg, v0, v1}, $big-><init>(${s}I)V"

    private fun spec(reg: String, modulus: String, type: String = pub, second: String = "v12") =
        "new-instance $reg, $type\ninvoke-direct {$reg, $modulus, $second}, $type-><init>($big$big)V"

    private fun factory(reg: String = "v6") = "const-string v0, \"RSA\"\ninvoke-static {v0}, $kf->getInstance($s)$kf\nmove-result-object $reg"

    private fun public(reg: String, spec: String, factory: String = "v6") =
        "invoke-virtual {$factory, $spec}, $kf->generatePublic(Ljava/security/spec/KeySpec;)Ljava/security/PublicKey;\nmove-result-object $reg"

    private fun get(reg: String, type: String, name: String) = "const-string v0, \"$name\"\ninvoke-static {v0}, $type->getInstance($s)$type\nmove-result-object $reg"

    private fun encrypt(key: String) = "const/4 v0, 0x1\ninvoke-virtual {v8, v0, $key}, $cipher->init(ILjava/security/Key;)V"

    private val oaep = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"

    // ---- 1. constant modulus ----------------------------------------------------------------------------------------

    @Test
    fun `a public key spec with a constant modulus has its size`() {
        val u = use("RSAPublicKeySpec.<init>", number("v2", n1024), spec("v4", "v2"))
        assertEquals(c("RSA") to (c(1024) to null), u.rawAlgorithm to size(u))
    }

    @Test
    fun `a private key spec with constant values is a shipped private key and no number is kept`() {
        val all = findings(number("v2", n1024), number("v3", secret), spec("v4", "v2", prv, "v3"))
        val key = all.filterIsInstance<PrivateKeyFound>().single()
        assertEquals("RSA" to 1024, key.keyType to key.size)
        assertFalse(all.toString().let { secret in it || n1024 in it })
    }

    @Test
    fun `a private key spec with a run-time exponent is only a size`() {
        val all = findings(number("v2", n1024), spec("v4", "v2", prv, "v12"))
        assertEquals(emptyList(), all.filterIsInstance<PrivateKeyFound>())
        assertEquals(c(1024), (all.single() as AlgorithmUse).params["keySize"])
    }

    @Test
    fun `a modulus from bytes has its size`() {
        val bytes = "const/16 v1, 0x80\nnew-array v3, v1, [B\nfill-array-data v3, :data\nnew-instance v2, $big\nconst/4 v0, 0x1\n" +
            "invoke-direct {v2, v0, v3}, $big-><init>(I[B)V"
        val data = ":data\n.array-data 1\n" + "0x71t\n".repeat(127) + "0x71t\n.end array-data"
        val u = use("RSAPublicKeySpec.<init>", bytes, spec("v4", "v2"), "return-void", data)
        assertEquals(c(1023), u.params["keySize"])
    }

    @Test
    fun `two moduli chosen by a branch are both listed, an unknown one is named`() {
        val two = use("RSAPublicKeySpec.<init>", either(number("v2", n1024), number("v2", n2048)), spec("v4", "v2"))
        assertEquals(null to c("1024,2048"), size(two))
        val open = use("RSAPublicKeySpec.<init>", either(number("v2", n1024), "move-object v2, v12"), spec("v4", "v2"))
        assertEquals(null to c("1024,unknown"), size(open))
    }

    @Test
    fun `numbers that are no readable RSA modulus give nothing`() {
        val random = "new-instance v2, $big\nconst/16 v1, 0x400\ninvoke-direct {v2, v1, v12}, $big-><init>(ILjava/util/Random;)V"
        for (n in listOf(
            random, "move-object v2, v12", number("v2", "c" + "7".repeat(254) + "2"), number("v2", "-$n1024"), number("v2", "not a number"),
            number("v2", "10001"), number("v2", "f".repeat(4097)), number("v2", n1024, 36),
        )) {
            // The class name still says RSA (F02l): listed, without a size, and no private key.
            val u = findings(n, spec("v4", "v2")).single() as AlgorithmUse
            assertEquals(c("RSA") to (null to null), u.rawAlgorithm to size(u), n.take(80))
        }
    }

    @Test
    fun `a modulus over the limit is named as a key the scan cannot handle`() {
        val code = listOf(number("v2", n2048), spec("v4", "v2"), "return-void").joinToString("\n")
        val dex = DexBuilder.dex(DexBuilder.cls("Lcom/bank/K;", body = code, registers = 16))
        fun codes(limit: Int) = DexTestSupport.runAll(DexTestSupport.apk(mapOf("classes.dex" to dex))) {
            FakeContext(limits = FakeContext.DEFAULT_LIMITS.copy(maxRsaModulusBits = limit))
        }.values.flatMap { run -> run.result.diagnostics.map { it.code } }
        assertEquals(listOf("KEY-UNSUPPORTED"), codes(1024))
        assertEquals(emptyList(), codes(2048))
    }

    /** The diagnostics and the private keys of a scan with the shipped limits. */
    private fun scanned(vararg body: String): Pair<List<String>, Int> {
        val dex = DexBuilder.dex(DexBuilder.cls("Lcom/bank/K;", body = (body.toList() + "return-void").joinToString("\n"), registers = 16))
        val results = DexTestSupport.runAll(DexTestSupport.apk(mapOf("classes.dex" to dex))).values.map { it.result }
        return results.flatMap { r -> r.diagnostics.map { it.code } } to results.sumOf { r -> r.findings.count { it is PrivateKeyFound } }
    }

    /** A modulus of 16384 bits, the shipped limit, written so that it is longer than a constant may be. */
    @Test
    fun `a constant modulus too long to be read is named`() {
        val n = java.math.BigInteger.ONE.shiftLeft(16383).add(java.math.BigInteger.ONE)
        val decimal = number("v2", n.toString(), 10)
        val bytes = "const/16 v1, 0x801\nnew-array v3, v1, [B\nfill-array-data v3, :data\nnew-instance v2, $big\n" +
            "invoke-direct {v2, v3}, $big-><init>([B)V"
        val data = ":data\n.array-data 1\n" + n.toByteArray().joinToString("") { "${it}t\n" } + ".end array-data"
        val unsupported = listOf("KEY-UNSUPPORTED")
        assertEquals(unsupported, scanned(decimal, spec("v4", "v2")).first)
        assertEquals(unsupported, scanned(bytes, spec("v4", "v2"), "return-void", data).first)
        assertEquals(unsupported, scanned(decimal, number("v3", secret), spec("v4", "v2", prv, "v3")).first)
        // The modulus is read and the private value is too long: it is a constant all the same.
        val long = number("v3", n.subtract(java.math.BigInteger.TWO).toString(), 10)
        assertEquals(emptyList<String>() to 1, scanned(number("v2", n.toString(16)), long, spec("v4", "v2", prv, "v3")))
    }

    @Test
    fun `the public exponent limit says what is no private value`() {
        val code = listOf(number("v2", n1024), number("v3", "10001"), spec("v4", "v2", prv, "v3"), "return-void").joinToString("\n")
        val idx = DexIndexer.build(DexBuilder.dex(DexBuilder.cls("Lcom/bank/K;", body = code, registers = 16)), "classes.dex", Long.MAX_VALUE)
        val reading = SinkRules.KeyReading(FakeContext.DEFAULT_LIMITS.copy(maxRsaPublicExponent = 3), 20_000)
        val all = SinkRules(FakeContext.BUNDLED_THRESHOLDS.android, keys = reading).findings(idx.callSites)
        assertEquals(1, all.filterIsInstance<PrivateKeyFound>().size)
    }

    @Test
    fun `a public exponent in a private key spec is no shipped private key`() {
        for (e in listOf(number("v3", "10001"), number("v3", "65537", 10), number("v3", "3"))) {
            val all = findings(number("v2", n1024), e, spec("v4", "v2", prv, "v3"))
            assertEquals(emptyList(), all.filterIsInstance<PrivateKeyFound>(), e)
            assertEquals(c(1024), (all.single() as AlgorithmUse).params["keySize"], e)
        }
    }

    // ---- 2. the old Keystore builder ---------------------------------------------------------------------------------

    private val rsaGenerator = "const-string v0, \"RSA\"\nconst-string v1, \"AndroidKeyStore\"\ninvoke-static {v0, v1}, $kpg->getInstance($s$s)$kpg\nmove-result-object v6"
    private val oldBuilder = "new-instance v2, $old\ninvoke-direct {v2, v12}, $old-><init>(Landroid/content/Context;)V"
    private val built = "invoke-virtual {v2}, $old->build()Landroid/security/KeyPairGeneratorSpec;\nmove-result-object v4"
    private val initialize = "invoke-virtual {v6, v4}, $kpg->initialize(Ljava/security/spec/AlgorithmParameterSpec;)V"

    private fun keySize(reg: String, b: String = old) = "invoke-virtual {v2, $reg}, $b->setKeySize(I)$b"

    private val small = "const/16 v3, 0x400"

    @Test
    fun `the old Keystore builder gives the generator its size`() {
        val u = use("KeyPairGenerator.getInstance", rsaGenerator, oldBuilder, small, keySize("v3"), built, initialize)
        assertEquals(c(1024) to null, size(u))
    }

    @Test
    fun `the old Keystore builder without a readable size gives no size and no default`() {
        assertEquals(null, use("KeyPairGenerator.getInstance", rsaGenerator, oldBuilder, built, initialize).params["keySize"] as? ArgValue.Const)
        val runtime = use("KeyPairGenerator.getInstance", rsaGenerator, oldBuilder, keySize("v12"), built, initialize)
        assertEquals(null, runtime.params["keySize"] as? ArgValue.Const)
        assertEquals(null, runtime.params["keySizes"])
    }

    @Test
    fun `two sizes of the old Keystore builder are both listed`() {
        val branch = either("$small\n${keySize("v3")}", "const/16 v3, 0x800\n${keySize("v3")}")
        assertEquals(null to c("1024,2048"), size(use("KeyPairGenerator.getInstance", rsaGenerator, oldBuilder, branch, built, initialize)))
    }

    private fun templates(vararg body: String) = findings(*body).filterIsInstance<KeyTemplateFound>()

    @Test
    fun `an old builder that says RSA and has no generator here is a key template`() {
        val type = "const-string v5, \"RSA\"\ninvoke-virtual {v2, v5}, $old->setKeyType($s)$old"
        val t = templates(oldBuilder, type, small, keySize("v3"), built).single()
        assertEquals("RSA" to 1024, t.algorithm to t.props.size)
        assertEquals(emptyList(), templates(oldBuilder, small, keySize("v3"), built))
    }

    private val builder = "new-instance v2, $new\nconst-string v5, \"alias\"\nconst/4 v7, 0x4\ninvoke-direct {v2, v5, v7}, $new-><init>(${s}I)V"

    private fun paddings(name: String, value: String) = "const/4 v5, 0x1\nnew-array v7, v5, [$s\nconst-string v5, \"$value\"\nconst/4 v0, 0x0\n" +
        "aput-object v5, v7, v0\ninvoke-virtual {v2, v7}, $new->$name([$s)$new"

    @Test
    fun `a builder without a generator that only RSA paddings fit is RSA`() {
        val t = templates(builder, paddings("setSignaturePaddings", "PKCS1"), small, keySize("v3", new)).single()
        assertEquals("RSA" to 1024, t.algorithm to t.props.size)
        val branch = either("$small\n${keySize("v3", new)}", "const/16 v3, 0x800\n${keySize("v3", new)}")
        val two = templates(builder, paddings("setEncryptionPaddings", "OAEPPadding"), branch).single()
        assertEquals("RSA" to listOf("1024", "2048"), two.algorithm to two.sizes)
        val none = templates(builder, paddings("setEncryptionPaddings", "PKCS7Padding"), small, keySize("v3", new)).single()
        assertEquals("runtime", none.algorithm)
    }

    @Test
    fun `NoPadding set in a call of its own is not RSA`() {
        val aes = "${blockModes("ECB")}\n${paddings("setEncryptionPaddings", "NoPadding")}\nconst/16 v3, 0x100\n${keySize("v3", new)}"
        val t = templates(builder, either(paddings("setEncryptionPaddings", "PKCS1Padding"), aes)).single()
        assertEquals("runtime", t.algorithm)
    }

    @Test
    fun `PKCS1 or OAEP next to NoPadding is still RSA, NoPadding alone is not`() {
        fun two(a: String, b: String) = "const/4 v5, 0x2\nnew-array v7, v5, [$s\nconst-string v5, \"$a\"\nconst/4 v0, 0x0\naput-object v5, v7, v0\n" +
            "const-string v5, \"$b\"\nconst/4 v0, 0x1\naput-object v5, v7, v0\ninvoke-virtual {v2, v7}, $new->setEncryptionPaddings([$s)$new"
        for (padding in listOf("PKCS1Padding", "OAEPPadding")) {
            val t = templates(builder, two(padding, "NoPadding"), blockModes("ECB"), small, keySize("v3", new)).single()
            assertEquals("RSA" to 1024, t.algorithm to t.props.size, padding)
        }
        val gcm = templates(builder, two("PKCS1Padding", "NoPadding"), blockModes("GCM"), small, keySize("v3", new)).single()
        assertEquals("runtime", gcm.algorithm)
        val alone = templates(builder, paddings("setEncryptionPaddings", "NoPadding"), small, keySize("v3", new)).single()
        assertEquals("runtime", alone.algorithm)
    }

    // ---- 3. a constant key used by a call ----------------------------------------------------------------------------

    private fun spki(bits: Int): String =
        Base64.getEncoder().encodeToString(KeyPairGenerator.getInstance("RSA").apply { initialize(bits) }.generateKeyPair().public.encoded)

    private fun encoded(reg: String, base64: String) = "const-string v0, \"$base64\"\nconst/4 v1, 0x0\n" +
        "invoke-static {v0, v1}, Landroid/util/Base64;->decode(${s}I)[B\nmove-result-object v3\nnew-instance $reg, $x509\ninvoke-direct {$reg, v3}, $x509-><init>([B)V"

    private val rsaCipher = "Cipher.getInstance"

    @Test
    fun `a key from Base64 SPKI gives the OAEP call its size`() {
        val u = use(rsaCipher, encoded("v4", spki(1024)), factory(), public("v5", "v4"), get("v8", cipher, oaep), encrypt("v5"))
        assertEquals(c(1024) to null, size(u))
    }

    @Test
    fun `a PKCS8 key and a URL-safe Base64 key give the call their size`() {
        val pair = KeyPairGenerator.getInstance("RSA").apply { initialize(1024) }.generateKeyPair()
        val pkcs8 = "Ljava/security/spec/PKCS8EncodedKeySpec;"
        val private = "invoke-virtual {v6, v4}, $kf->generatePrivate(Ljava/security/spec/KeySpec;)Ljava/security/PrivateKey;\nmove-result-object v5"
        val bytes = encoded("v4", Base64.getEncoder().encodeToString(pair.private.encoded)).replace(x509, pkcs8)
        val sign = "invoke-virtual {v8, v5}, $sig->initSign(Ljava/security/PrivateKey;)V"
        assertEquals(c(1024) to null, size(use("Signature.getInstance", bytes, factory(), private, get("v8", sig, "SHA256withRSA"), sign)))
        // Until the text has a character that only the URL-safe alphabet has.
        var url = ""
        while ('-' !in url && '_' !in url) url = Base64.getUrlEncoder().withoutPadding().encodeToString(Base64.getDecoder().decode(spki(1024)))
        assertEquals(c(1024) to null, size(use(rsaCipher, encoded("v4", url), factory(), public("v5", "v4"), get("v8", cipher, oaep), encrypt("v5"))))
    }

    @Test
    fun `a sized cipher that is handed on also lists an unknown size`() {
        val handed = "invoke-static {v8}, Lcom/bank/Other;->use($cipher)V"
        val u = use(rsaCipher, factory(), key("v5", n1024), get("v8", cipher, oaep), encrypt("v5"), handed)
        assertEquals(null to c("1024,unknown"), size(u))
    }

    @Test
    fun `a key from a constant modulus gives initVerify its size`() {
        val verify = "invoke-virtual {v8, v5}, $sig->initVerify(Ljava/security/PublicKey;)V"
        val u = use("Signature.getInstance", number("v2", n1024), spec("v4", "v2"), factory(), public("v5", "v4"), get("v8", sig, "SHA256withRSA"), verify)
        assertEquals(c(1024) to null, size(u))
    }

    @Test
    fun `a private key from a constant modulus gives initSign its size`() {
        val private = "invoke-virtual {v6, v4}, $kf->generatePrivate(Ljava/security/spec/KeySpec;)Ljava/security/PrivateKey;\nmove-result-object v5"
        val sign = "invoke-virtual {v8, v5}, $sig->initSign(Ljava/security/PrivateKey;)V"
        val u = use("Signature.getInstance", number("v2", n2048), spec("v4", "v2", prv), factory(), private, get("v8", sig, "SHA256withRSA"), sign)
        assertEquals(c(2048) to null, size(u))
    }

    private fun key(reg: String, n: String) = "${number("v2", n)}\n${spec("v4", "v2")}\n${public(reg, "v4")}"

    @Test
    fun `two possible keys are listed, a key that is not constant is named unknown`() {
        val two = use(rsaCipher, factory(), either(key("v5", n1024), key("v5", n2048)), get("v8", cipher, oaep), encrypt("v5"))
        assertEquals(null to c("1024,2048"), size(two))
        val open = use(rsaCipher, factory(), either(key("v5", n1024), "move-object v5, v12"), get("v8", cipher, oaep), encrypt("v5"))
        assertEquals(null to c("1024,unknown"), size(open))
        val calls = use(rsaCipher, factory(), key("v5", n1024), get("v8", cipher, oaep), encrypt("v5"), encrypt("v12"))
        assertEquals(null to c("1024,unknown"), size(calls))
    }

    @Test
    fun `a run-time key or a key for an AES cipher gives no size`() {
        assertEquals(null to null, size(use(rsaCipher, get("v8", cipher, oaep), encrypt("v12"))))
        val spec = "new-instance v4, $x509\ninvoke-direct {v4, v12}, $x509-><init>([B)V"
        assertEquals(null to null, size(use(rsaCipher, spec, factory(), public("v5", "v4"), get("v8", cipher, oaep), encrypt("v5"))))
        assertEquals(null to null, size(use(rsaCipher, factory(), key("v5", n1024), get("v8", cipher, "AES/GCM/NoPadding"), encrypt("v5"))))
    }

    // ---- review round 1: only RSA, and the cost ---------------------------------------------------------------------

    private fun blockModes(value: String) = paddings("setBlockModes", value)

    @Test
    fun `a builder that one branch sets up for another algorithm is not RSA`() {
        val rsaSide = "const/16 v3, 0x800\n${keySize("v3", new)}\n${paddings("setEncryptionPaddings", "OAEPPadding")}"
        val aesSide = "const/16 v3, 0x100\n${keySize("v3", new)}\n${blockModes("GCM")}\n${paddings("setEncryptionPaddings", "NoPadding")}"
        val withoutRsaSize = paddings("setEncryptionPaddings", "OAEPPadding")
        for (body in listOf(either(rsaSide, aesSide), either(withoutRsaSize, aesSide))) {
            assertEquals("runtime", templates(builder, body).single().algorithm, body)
        }
        fun type(v: String) = "const-string v5, \"$v\"\ninvoke-virtual {v2, v5}, $old->setKeyType($s)$old"
        val types = either(type("EC"), type("RSA"))
        assertEquals(emptyList(), templates(oldBuilder, types, "const/16 v3, 0x100", keySize("v3"), built))
    }

    @Test
    fun `another or an unreadable key type of the old builder gives an RSA generator no size`() {
        for (type in listOf("const-string v5, \"EC\"", "move-object v5, v12")) {
            val set = "$type\ninvoke-virtual {v2, v5}, $old->setKeyType($s)$old\nconst/16 v3, 0x100\n${keySize("v3")}"
            val u = use("KeyPairGenerator.getInstance", rsaGenerator, oldBuilder, set, built, initialize)
            assertEquals(null to null, (u.params["keySize"] as? ArgValue.Const) to u.params["keySizes"], type)
            val unread = "The code sets the key size 256 for a key whose type the scan cannot read; if it is RSA, this is below 2048 bits"
            val other = "The code asks for an RSA key but sets key type EC, size 256; the list does not show this size"
            val expected = if ("v12" in type) true to unread else false to other
            assertEquals(expected, notes.last().let { it.mayBeWeak to it.what }, "$notes")
        }
        val same = "const-string v5, \"RSA\"\ninvoke-virtual {v2, v5}, $old->setKeyType($s)$old\n$small\n${keySize("v3")}"
        assertEquals(c(1024), use("KeyPairGenerator.getInstance", rsaGenerator, oldBuilder, same, built, initialize).params["keySize"])
    }

    @Test
    fun `a name that may be AES gets no RSA size`() {
        val name = either("const-string v0, \"$oaep\"", "const-string v0, \"AES/GCM/NoPadding\"", "n")
        val get = "invoke-static {v0}, $cipher->getInstance($s)$cipher\nmove-result-object v8"
        val u = use(rsaCipher, factory(), key("v5", n1024), name, get, encrypt("v5"))
        assertEquals(null to null, size(u))
    }

    private fun timed(vararg body: String): Long {
        val start = System.nanoTime()
        findings(*body)
        val millis = (System.nanoTime() - start) / 1_000_000
        println("constant keys: $millis ms")
        return millis
    }

    /** A spec of [type] on the bytes in v3, the key it makes, and a signature that gets it. */
    private fun useBytes(type: String, private: Boolean): String {
        val (make, returned, start) = if (private) {
            Triple("generatePrivate", "Ljava/security/PrivateKey;", "initSign")
        } else {
            Triple("generatePublic", "Ljava/security/PublicKey;", "initVerify")
        }
        return "new-instance v4, $type\ninvoke-direct {v4, v3}, $type-><init>([B)V\n" +
            "invoke-virtual {v6, v4}, $kf->$make(Ljava/security/spec/KeySpec;)$returned\nmove-result-object v5\n" +
            "invoke-virtual {v8, v5}, $sig->$start($returned)V"
    }

    private val decode = "invoke-static {v0, v1}, Landroid/util/Base64;->decode(${s}I)[B\nmove-result-object v3"

    /** A DSA private key whose public half takes long to derive; only RSA keys are of interest. */
    @Test
    fun `private keys of other algorithms cost no arithmetic`() {
        val random = java.util.Random(7)
        fun number(bits: Int) = java.math.BigInteger(bits, random).setBit(bits - 1).setBit(0)
        val p = number(5800)
        val q = number(5799).clearBit(5797)
        val algorithm = AlgorithmIdentifier(X9ObjectIdentifiers.id_dsa, DSAParameter(p, q, number(5700)))
        val der = PrivateKeyInfo(algorithm, ASN1Integer(number(5798).clearBit(5796))).encoded
        val pkcs8 = "Ljava/security/spec/PKCS8EncodedKeySpec;"
        val load = "const-string v0, \"${Base64.getEncoder().encodeToString(der)}\"\nconst/4 v1, 0x0"
        val millis = timed(factory(), get("v8", sig, "SHA256withRSA"), load, List(400) { "$decode\n${useBytes(pkcs8, true)}" }.joinToString("\n"))
        assertTrue(millis < 8_000, "$millis ms")
    }

    /** One decoder call that may read fifteen long keys, and very many specs on its bytes. */
    @Test
    fun `the bytes of one decoder call are read once`() {
        fun long(i: Int): String {
            val many = DERSequence(Array(900) { ASN1Integer((i + it % 7).toLong()) })
            val info = SubjectPublicKeyInfo(AlgorithmIdentifier(ASN1ObjectIdentifier("1.2.3.4"), many), byteArrayOf(1))
            return Base64.getEncoder().encodeToString(info.encoded)
        }
        // With the empty string before them these are the sixteen values the tracker follows; one of them is a real key.
        val real = spki(1024)
        val strings = (0 until 15).joinToString("\n") { "const/16 v9, $it\nif-ne v12, v9, :n$it\nconst-string v0, \"${if (it == 0) real else long(it)}\"\ngoto :go\n:n$it" }
        val decoders = (0 until 8).joinToString("\n") { "const/16 v9, $it\nif-ne v12, v9, :d$it\n$decode\ngoto :done\n:d$it" }
        val body = arrayOf(
            factory(), get("v8", sig, "SHA256withRSA"), "const-string v0, \"\"", strings, ":go\nconst/4 v1, 0x0", "$decoders\n$decode\n:done",
            List(8000) { useBytes(x509, false) }.joinToString("\n"),
        )
        assertEquals(c("1024,unknown"), use("Signature.getInstance", *body).params["keySizes"])
        val millis = timed(*body)
        assertTrue(millis < 8_000, "$millis ms")
    }

    @Test
    fun `an old builder used very often is cheap`() {
        val sizes = List(8000) { "const/16 v3, ${2048 + it}\n${keySize("v3")}" }.joinToString("\n")
        val millis = timed(rsaGenerator, oldBuilder, sizes, built, List(8000) { initialize }.joinToString("\n"))
        assertTrue(millis < 8_000, "$millis ms")
    }

    // ---- F02l: a key spec names its algorithm ------------------------------------------------------------------------

    private val crt = "Ljava/security/spec/RSAPrivateCrtKeySpec;"
    private val ecPub = "Ljava/security/spec/ECPublicKeySpec;"
    private val ecPrv = "Ljava/security/spec/ECPrivateKeySpec;"

    /** Modulus in [n], public exponent in [e], private exponent in [d]; the five CRT values are unknown. */
    private fun crtSpec(n: String = "v12", e: String = "v12", d: String = "v12") =
        "new-instance v4, $crt\nmove-object v5, $n\nmove-object v6, $e\nmove-object v7, $d\n" +
            "invoke-direct/range {v4 .. v12}, $crt-><init>(${big.repeat(8)})V"

    private fun ecSpec(reg: String, type: String = ecPub) = "new-instance $reg, $type\n" +
        "invoke-direct {$reg, v12, v13}, $type-><init>(${if (type == ecPub) "Ljava/security/spec/ECPoint;" else big}Ljava/security/spec/ECParameterSpec;)V"

    private fun rows(found: List<RawFinding>) = found.filterIsInstance<AlgorithmUse>().map { Triple(it.sinkApi, it.rawAlgorithm, size(it)) }

    private val none: Pair<ArgValue?, ArgValue?> = null to null

    private fun row(api: String, alg: String, bits: Int? = null) = Triple(api, c(alg), bits?.let { c(it) to null } ?: none)

    private val factoryApi = "KeyFactory.getInstance"

    private fun named(name: String, reg: String = "v6") = "const-string v0, \"$name\"\ninvoke-static {v0}, $kf->getInstance($s)$kf\nmove-result-object $reg"

    @Test
    fun `every RSA spec and EC spec made from run-time values names its algorithm`() {
        for ((body, expected) in listOf(
            spec("v4", "v12") to row("RSAPublicKeySpec.<init>", "RSA"),
            spec("v4", "v12", prv) to row("RSAPrivateKeySpec.<init>", "RSA"),
            crtSpec() to row("RSAPrivateCrtKeySpec.<init>", "RSA"),
            ecSpec("v4") to row("ECPublicKeySpec.<init>", "EC"),
            ecSpec("v4", ecPrv) to row("ECPrivateKeySpec.<init>", "EC"),
        )) {
            val all = findings(body)
            assertEquals(listOf(expected), rows(all), body)
            assertEquals(Confidence.HIGH, all.single().confidence, body)
        }
    }

    @Test
    fun `constant CRT values are a size and a shipped private key and no number is kept`() {
        val values = "${number("v2", n1024)}\n${number("v3", "10001")}\n${number("v13", secret)}"
        val all = findings(values, crtSpec("v2", "v3", "v13"))
        val key = all.filterIsInstance<PrivateKeyFound>().single()
        assertEquals("RSA" to 1024, key.keyType to key.size)
        assertFalse(all.toString().let { secret in it || n1024 in it })
        val public = findings(number("v2", n1024), crtSpec("v2"))
        assertEquals(listOf(row("RSAPrivateCrtKeySpec.<init>", "RSA", 1024)), rows(public))
        assertEquals(emptyList(), public.filterIsInstance<PrivateKeyFound>())
    }

    @Test
    fun `CRT with a public exponent as private value or only a public constant ships no private key`() {
        for (body in listOf(
            listOf(number("v2", n1024), number("v3", "10001"), crtSpec("v2", d = "v3")),
            // The second number is the public exponent, not the private one.
            listOf(number("v2", n1024), number("v3", secret), crtSpec("v2", e = "v3")),
        )) {
            val all = findings(*body.toTypedArray())
            assertEquals(emptyList(), all.filterIsInstance<PrivateKeyFound>())
            assertEquals(listOf(row("RSAPrivateCrtKeySpec.<init>", "RSA", 1024)), rows(all))
        }
    }

    @Test
    fun `a factory whose only key has one size shows that size`() {
        for (body in listOf(
            listOf(factory(), key("v5", n1024)),
            listOf(factory(), encoded("v4", spki(1024)), public("v5", "v4")),
            listOf(factory(), encoded("v4", spki(1024)), public("v5", "v4"), public("v7", "v4")),
        )) {
            val found = rows(findings(*body.toTypedArray())).filter { it.first == factoryApi }
            assertEquals(listOf(row(factoryApi, "RSA", 1024)), found, body.toString())
        }
    }

    @Test
    fun `a factory with two sizes, an unknown spec, another call or handed on gets no size`() {
        val getSpec = "const-class v0, $pub\ninvoke-virtual {v6, v12, v0}, $kf->getKeySpec(Ljava/security/Key;Ljava/lang/Class;)Ljava/security/spec/KeySpec;"
        val handed = "invoke-static {v6}, Lcom/bank/Other;->use($kf)V"
        for (body in listOf(
            listOf(factory(), key("v5", n1024), key("v7", n2048)),
            listOf(factory(), key("v5", n1024), public("v7", "v12")),
            listOf(factory(), key("v5", n1024), getSpec),
            listOf(factory(), key("v5", n1024), handed),
            listOf(factory()),
            listOf(named("EC"), encoded("v4", spki(1024)), public("v5", "v4")),
        )) {
            val found = rows(findings(*body.toTypedArray())).single { it.first == factoryApi }
            assertEquals(none, found.third, body.toString())
        }
    }

    @Test
    fun `a factory that says the algorithm without a size stands for a run-time spec`() {
        assertEquals(listOf(row(factoryApi, "RSA")), rows(findings(factory(), spec("v4", "v12"), public("v5", "v4"))))
        assertEquals(listOf(row(factoryApi, "EC")), rows(findings(named("EC"), ecSpec("v4"), public("v5", "v4"))))
        // A factory of the other algorithm does not.
        assertEquals(listOf(row(factoryApi, "RSA"), row("ECPublicKeySpec.<init>", "EC")), rows(findings(factory(), ecSpec("v4"))))
        // An unreadable factory name keeps its row; the spec has its own.
        val runtime = rows(findings("invoke-static {v12}, $kf->getInstance($s)$kf\nmove-result-object v6", spec("v4", "v12"), public("v5", "v4")))
        assertEquals(listOf("KeyFactory.getInstance" to ArgValue.Runtime, "RSAPublicKeySpec.<init>" to c("RSA")), runtime.map { it.first to it.second })
    }

    @Test
    fun `a sized RSA factory beside a run-time spec gives both rows`() {
        val all = findings(factory(), encoded("v4", spki(1024)), public("v5", "v4"), spec("v2", "v12"))
        assertEquals(listOf(row(factoryApi, "RSA", 1024), row("RSAPublicKeySpec.<init>", "RSA")), rows(all))
    }

    /** The body as the only method [method] of a class with the superclass [superName]. */
    private fun inClass(superName: String, method: String, vararg body: String): List<RawFinding> {
        val smali = ".class public Lcom/bank/K;\n.super $superName\n.method public $method\n.registers 20\n" +
            body.joinToString("\n") + "\nconst/4 v0, 0x0\nreturn-object v0\n.end method\n"
        val idx = DexIndexer.build(DexBuilder.dex(smali), "classes.dex", Long.MAX_VALUE)
        val reading = FakeContext().let { SinkRules.KeyReading(it.limits, it.budgets.asn1NodesPerObject) }
        return SinkRules(FakeContext.BUNDLED_THRESHOLDS.android, keys = reading, superclassChain = idx::superclassChain).findings(idx.callSites)
    }

    private val getKeySpec = "engineGetKeySpec(Ljava/security/Key;Ljava/lang/Class;)Ljava/security/spec/KeySpec;"
    private val spiClass = "Ljava/security/KeyFactorySpi;"
    private val elsewhere = "Lorg/provider/BaseKeyFactorySpi;"

    @Test
    fun `a provider converter gets no row without a size`() {
        assertEquals(emptyList(), inClass(spiClass, "helper()Ljava/lang/Object;", spec("v4", "v12")))
        for (method in listOf(
            getKeySpec, "engineGeneratePublic(Ljava/security/spec/KeySpec;)Ljava/security/PublicKey;",
            "engineGeneratePrivate(Ljava/security/spec/KeySpec;)Ljava/security/PrivateKey;", "engineTranslateKey(Ljava/security/Key;)Ljava/security/Key;",
        )) {
            assertEquals(emptyList(), inClass(elsewhere, method, spec("v4", "v12")), method)
        }
        val constant = inClass(spiClass, getKeySpec, number("v2", n1024), number("v3", secret), spec("v4", "v2", prv, "v3"))
        assertEquals(1, constant.filterIsInstance<PrivateKeyFound>().size)
        assertEquals(listOf(row("RSAPublicKeySpec.<init>", "RSA", 1024)), rows(inClass(spiClass, getKeySpec, number("v2", n1024), spec("v4", "v2"))))
    }

    @Test
    fun `an app class with a method of that name but no such superclass still reports`() {
        val expected = listOf(row("RSAPublicKeySpec.<init>", "RSA"))
        assertEquals(expected, rows(inClass("Ljava/lang/Object;", getKeySpec, spec("v4", "v12"))))
        assertEquals(expected, rows(inClass(elsewhere, "toKeySpec(Ljava/security/Key;)Ljava/security/spec/KeySpec;", spec("v4", "v12"))))
        assertEquals(expected, rows(inClass(elsewhere, "engineGetKeySpec(Ljava/security/Key;)Ljava/security/spec/KeySpec;", spec("v4", "v12"))))
    }

    @Test
    fun `very many specs and factories in one method are cheap`() {
        val specs = List(4000) { spec("v4", "v12") + "\n" + public("v5", "v4") }.joinToString("\n")
        val factories = List(4000) { factory() + "\n" + public("v5", "v12") }.joinToString("\n")
        val millis = timed(factories, specs)
        assertTrue(millis < 8_000, "$millis ms")
    }

    @Test
    fun `when the step budget runs out a factory and a spec get no size`() {
        val code = listOf(number("v2", n1024), spec("v4", "v2"), factory(), public("v5", "v4"), "return-void").joinToString("\n")
        val dex = DexBuilder.dex(DexBuilder.cls("Lcom/bank/K;", body = code, registers = 16))
        val reading = FakeContext().let { SinkRules.KeyReading(it.limits, it.budgets.asn1NodesPerObject) }
        for (steps in 1L..5L) {
            val idx = DexIndexer.build(dex, "classes.dex", steps)
            val all = SinkRules(FakeContext.BUNDLED_THRESHOLDS.android, keys = reading).findings(idx.callSites)
            assertEquals(emptyList(), all.filterIsInstance<AlgorithmUse>().filter { size(it) != none }, "$steps steps")
        }
    }
}
