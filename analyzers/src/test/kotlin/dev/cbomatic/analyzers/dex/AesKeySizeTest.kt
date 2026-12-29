package dev.cbomatic.analyzers.dex

import dev.cbomatic.analyzers.dex.Track.findings
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.RawFinding
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json

/**
 * C02 and C02b: the AES key size of a cipher and a `SecretKeySpec` whose key is made in the same method. Registers: v0 cipher, v1 mode, v2 key,
 * v3 key bytes, v4 algorithm name, v5 scratch, v6 generator, v8 the method's unknown value (never written).
 */
class AesKeySizeTest {
    private val registers = 12

    private fun cipher(name: String = "AES/GCM/NoPadding") = """
        const-string v0, "$name"
        invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
        move-result-object v0
        const/4 v1, 0x1
    """

    private val init = "invoke-virtual {v0, v1, v2}, Ljavax/crypto/Cipher;->init(ILjava/security/Key;)V"

    /** `new SecretKeySpec(v3, "AES")` into v2. */
    private val spec = """
        const-string v4, "AES"
        new-instance v2, Ljavax/crypto/spec/SecretKeySpec;
        invoke-direct {v2, v3, v4}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V
    """

    private fun bytes(n: Int) = "const/16 v5, $n\nnew-array v3, v5, [B"

    private fun generator(alg: String = "AES") = """
        const-string v4, "$alg"
        invoke-static {v4}, Ljavax/crypto/KeyGenerator;->getInstance(Ljava/lang/String;)Ljavax/crypto/KeyGenerator;
        move-result-object v6
    """

    private fun genInit(n: Int) = "const/16 v5, $n\ninvoke-virtual {v6, v5}, Ljavax/crypto/KeyGenerator;->init(I)V"

    private val generate = "invoke-virtual {v6}, Ljavax/crypto/KeyGenerator;->generateKey()Ljavax/crypto/SecretKey;\nmove-result-object v2"

    private fun uses(body: String, api: String): List<AlgorithmUse> =
        findings("$body\nreturn-void", registers).filterIsInstance<AlgorithmUse>().filter { it.sinkApi == api }

    /** The key size of the only cipher in [body], or null when it is not determined. */
    private fun size(vararg body: String): Int? =
        (uses(body.joinToString("\n"), "Cipher.getInstance").single().params["keySize"] as? ArgValue.Const)?.v?.toInt()

    @Test
    fun `an array of constant length gives the size, whatever is written into it`() {
        for ((n, bits) in listOf(16 to 128, 24 to 192, 32 to 256)) assertEquals(bits, size(cipher(), bytes(n), spec, init))
        val random = "invoke-virtual {v8, v3}, Ljava/security/SecureRandom;->nextBytes([B)V"
        assertEquals(256, size(cipher(), bytes(32), random, spec, init))
    }

    @Test
    fun `a literal key gives the size and no form of its bytes`() {
        val key = "Can4ry-Pa55w0rd!"
        val literal = "const-string v3, \"$key\"\ninvoke-virtual {v3}, Ljava/lang/String;->getBytes()[B\nmove-result-object v3"
        assertEquals(128, size(cipher(), literal, spec, init))
        val body = listOf(cipher(), literal, spec, init, "return-void").joinToString("\n")
        val json = Json.encodeToString(ListSerializer(RawFinding.serializer()), findings(body, registers))
        assertFalse(json.contains(key) || json.contains(key.toByteArray().joinToString("") { "%02x".format(it) }), "key bytes in a finding")
        assertFalse(Track.sites(body, registers).any { s -> s.keyBits?.toString()?.contains(key) == true })
        assertTrue(json.contains("\"keySize\""))
    }

    @Test
    fun `a literal with a character outside ASCII is not counted`() {
        val literal = "const-string v3, \"Can4ry-Pa55w0rd\\u00e9\"\ninvoke-virtual {v3}, Ljava/lang/String;->getBytes()[B\nmove-result-object v3"
        assertEquals(null, size(cipher(), literal, spec, init))
    }

    @Test
    fun `bytes from outside the method or of an unknown length are not determined`() {
        assertEquals(null, size(cipher(), "move-object v3, v8", spec, init), "an unknown array")
        assertEquals(null, size(cipher(), "move-object v2, v8", init), "an unknown key")
        assertEquals(null, size(cipher(), "new-array v3, v8, [B", spec, init), "an unknown length")
        assertEquals(null, size(cipher(), "sget-object v3, Lcom/bank/T;->K:[B", spec, init), "a field")
        assertEquals(null, size(cipher(), "invoke-static {}, Lcom/bank/U;->key()[B\nmove-result-object v3", spec, init), "a helper")
        val runtimeText = "invoke-virtual {v8}, Ljava/lang/String;->getBytes()[B\nmove-result-object v3"
        assertEquals(null, size(cipher(), runtimeText, spec, init), "a runtime string")
        assertEquals(null, size(cipher(), bytes(20), spec, init), "not an AES key length")
    }

    @Test
    fun `a copy with constant bounds and the four-argument constructor give the size`() {
        val copy = "const/16 v5, 16\ninvoke-static {v8, v5}, Ljava/util/Arrays;->copyOf([BI)[B\nmove-result-object v3"
        assertEquals(128, size(cipher(), copy, spec, init))
        val range = "const/16 v4, 16\nconst/16 v5, 48\ninvoke-static {v8, v4, v5}, Ljava/util/Arrays;->copyOfRange([BII)[B\nmove-result-object v3"
        assertEquals(256, size(cipher(), range, spec, init))
        val part = """
            const-string v4, "AES"
            const/4 v5, 0x0
            const/16 v7, 32
            new-instance v2, Ljavax/crypto/spec/SecretKeySpec;
            invoke-direct {v2, v8, v5, v7, v4}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BIILjava/lang/String;)V
        """
        assertEquals(256, size(cipher(), part, init))
    }

    private fun digest(alg: String) = """
        const-string v4, "$alg"
        invoke-static {v4}, Ljava/security/MessageDigest;->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;
        move-result-object v3
        invoke-virtual {v3, v8}, Ljava/security/MessageDigest;->digest([B)[B
        move-result-object v3
    """

    @Test
    fun `a hash counts only when its output length is an AES key length`() {
        assertEquals(256, size(cipher(), digest("SHA-256"), spec, init))
        assertEquals(128, size(cipher(), digest("MD5"), spec, init))
        assertEquals(null, size(cipher(), digest("SHA-1"), spec, init))
        assertEquals(null, size(cipher(), digest("SHA-256").replace("const-string v4, \"SHA-256\"", "move-object v4, v8"), spec, init))
    }

    private fun pbkdf2(alg: String, length: String) = """
        const/16 v5, 1000
        $length
        new-instance v2, Ljavax/crypto/spec/PBEKeySpec;
        invoke-direct {v2, v8, v8, v5, v7}, Ljavax/crypto/spec/PBEKeySpec;-><init>([C[BII)V
        const-string v3, "$alg"
        invoke-static {v3}, Ljavax/crypto/SecretKeyFactory;->getInstance(Ljava/lang/String;)Ljavax/crypto/SecretKeyFactory;
        move-result-object v3
        invoke-virtual {v3, v2}, Ljavax/crypto/SecretKeyFactory;->generateSecret(Ljava/security/spec/KeySpec;)Ljavax/crypto/SecretKey;
        move-result-object v3
        invoke-interface {v3}, Ljavax/crypto/SecretKey;->getEncoded()[B
        move-result-object v3
    """

    @Test
    fun `a password function counts only with PBKDF2 and a constant length`() {
        assertEquals(256, size(cipher(), pbkdf2("PBKDF2WithHmacSHA1", "const/16 v7, 256"), spec, init))
        assertEquals(null, size(cipher(), pbkdf2("PBKDF2WithHmacSHA1", "move v7, v9"), spec, init))
        assertEquals(null, size(cipher(), pbkdf2("PBEWithMD5AndDES", "const/16 v7, 256"), spec, init))
    }

    @Test
    fun `KeyGenerator init(size) reaches the cipher`() {
        assertEquals(128, size(cipher(), generator(), genInit(128), generate, init))
        assertEquals(256, size(cipher(), generator(), genInit(256), generate, init))
        assertEquals(256, size(cipher(), generator(), genInit(128), genInit(256), generate, init), "the last init before generateKey counts")
    }

    @Test
    fun `KeyGenerator without a constant size, for another algorithm or shared with other code is not determined`() {
        assertEquals(null, size(cipher(), generator(), generate, init), "the provider's default size")
        assertEquals(null, size(cipher(), generator(), "invoke-virtual {v6, v9}, Ljavax/crypto/KeyGenerator;->init(I)V", generate, init))
        val randomOnly = "invoke-virtual {v6, v8}, Ljavax/crypto/KeyGenerator;->init(Ljava/security/SecureRandom;)V"
        assertEquals(null, size(cipher(), generator(), genInit(256), randomOnly, generate, init), "a later init goes back to the default")
        assertEquals(null, size(cipher(), generator("HmacSHA256"), genInit(256), generate, init))
        val shared = "invoke-static {v6}, Lcom/bank/U;->setUp(Ljavax/crypto/KeyGenerator;)V"
        assertEquals(null, size(cipher(), generator(), genInit(256), shared, generate, init))
    }

    @Test
    fun `two paths with different sizes are not determined, with the same size they are`() {
        fun branches(a: Int, b: Int) = "if-eqz v9, :other\n${bytes(a)}\ngoto :join\n:other\n${bytes(b)}\n:join"
        assertEquals(null, size(cipher(), branches(16, 32), spec, init))
        assertEquals(256, size(cipher(), branches(32, 32), spec, init))
        val number = "const/16 v5, 128\nif-eqz v9, :join\nconst/16 v5, 256\n:join\ninvoke-virtual {v6, v5}, Ljavax/crypto/KeyGenerator;->init(I)V"
        assertEquals(null, size(cipher(), generator(), number, generate, init), "one init with two possible sizes")
        val calls = "if-eqz v9, :other\n${genInit(128)}\ngoto :join\n:other\n${genInit(256)}\n:join"
        assertEquals(null, size(cipher(), generator(), calls, generate, init), "two inits")
        val skipped = "if-eqz v9, :join\n${genInit(256)}\n:join"
        assertEquals(null, size(cipher(), generator(), skipped, generate, init), "one path without init")
        val key = "move-object v2, v8\nif-eqz v9, :join\n${bytes(32)}\n$spec\n:join"
        assertEquals(null, size(cipher(), key, init), "one path with a key from outside")
    }

    @Test
    fun `two inits of one cipher must agree`() {
        assertEquals(null, size(cipher(), bytes(16), spec, init, bytes(32), spec, init))
        assertEquals(null, size(cipher(), bytes(16), spec, init, "move-object v2, v8", init))
        assertEquals(128, size(cipher(), bytes(16), spec, init, init))
        val throughField = "sput-object v0, Lcom/bank/T;->C:Ljavax/crypto/Cipher;\nsget-object v0, Lcom/bank/T;->C:Ljavax/crypto/Cipher;\nmove-object v2, v8"
        assertEquals(null, size(cipher(), bytes(16), spec, init, throughField, init), "the cipher read back from a field")
    }

    @Test
    fun `a cipher that other code of the app can reach has no size`() {
        fun after(use: String) = size(cipher(), bytes(16), spec, init, use)
        assertEquals(null, after("sput-object v0, Lcom/bank/T;->C:Ljavax/crypto/Cipher;"), "static field")
        assertEquals(null, after("iput-object v0, v8, Lcom/bank/U;->c:Ljavax/crypto/Cipher;"), "instance field")
        assertEquals(null, after("const/4 v5, 0x0\naput-object v0, v8, v5"), "array")
        assertEquals(null, after("filled-new-array {v0}, [Ljavax/crypto/Cipher;\nmove-result-object v5"), "new array")
        assertEquals(null, after("invoke-static {v0}, Lcom/bank/U;->use(Ljavax/crypto/Cipher;)V"), "a method of the app")
        // Stored before the init: the order does not matter.
        assertEquals(null, size(cipher(), "sput-object v0, Lcom/bank/T;->C:Ljavax/crypto/Cipher;", bytes(16), spec, init))
    }

    @Test
    fun `a cipher given to the platform or returned keeps its size`() {
        val stream = "invoke-direct {v7, v8, v0}, Ljavax/crypto/CipherOutputStream;-><init>(Ljava/io/OutputStream;Ljavax/crypto/Cipher;)V"
        assertEquals(128, size(cipher(), bytes(16), spec, init, "new-instance v7, Ljavax/crypto/CipherOutputStream;\n$stream"))
        val prompt = "invoke-direct {v7, v0}, Landroid/hardware/biometrics/BiometricPrompt\$CryptoObject;-><init>(Ljavax/crypto/Cipher;)V"
        assertEquals(128, size(cipher(), bytes(16), spec, init, "new-instance v7, Landroid/hardware/biometrics/BiometricPrompt\$CryptoObject;\n$prompt"))
        // Read back from a platform collection and used with an unknown key in the same method.
        val list = """
            invoke-virtual {v8, v0}, Ljava/util/ArrayList;->add(Ljava/lang/Object;)Z
            invoke-virtual {v8, v9}, Ljava/util/ArrayList;->get(I)Ljava/lang/Object;
            move-result-object v0
            check-cast v0, Ljavax/crypto/Cipher;
            move-object v2, v8
        """
        assertEquals(null, size(cipher(), bytes(16), spec, init, list, init))
        val source = """
            .class public Lcom/bank/R;
            .super Ljava/lang/Object;
            .method public static r()Ljavax/crypto/Cipher;
                .registers $registers
                ${listOf(cipher(), bytes(16), spec, init).joinToString("\n")}
                return-object v0
            .end method
        """
        val returned = findings("return-void", 1, source).filterIsInstance<AlgorithmUse>().single { it.sinkApi == "Cipher.getInstance" }
        assertEquals(ArgValue.Const("128"), returned.params["keySize"])
    }

    @Test
    fun `an init on one of two ciphers counts for both`() {
        val two = """
            if-eqz v9, :other
            ${cipher("AES/CBC/PKCS5Padding")}
            goto :join
            :other
            ${cipher("AES/GCM/NoPadding")}
            :join
        """
        val sizes = uses("$two\n${bytes(32)}\n$spec\n$init", "Cipher.getInstance").map { it.params["keySize"] }
        assertEquals(listOf<ArgValue?>(ArgValue.Const("256"), ArgValue.Const("256")), sizes)
    }

    @Test
    fun `a generator kept from an earlier round of a loop does not take the new size`() {
        // Round 1 makes a 128-bit generator and keeps it in v10; round 2 makes a 256-bit one and uses the old one.
        val body = """
            const/4 v10, 0x0
            const/16 v5, 128
            :loop
            ${generator()}
            invoke-virtual {v6, v5}, Ljavax/crypto/KeyGenerator;->init(I)V
            const/16 v5, 256
            if-nez v10, :use
            move-object v10, v6
            goto :loop
            :use
            invoke-virtual {v6, v5}, Ljavax/crypto/KeyGenerator;->init(I)V
            invoke-virtual {v10}, Ljavax/crypto/KeyGenerator;->generateKey()Ljavax/crypto/SecretKey;
            move-result-object v2
        """
        assertEquals(null, size(cipher(), body, init))
    }

    @Test
    fun `an exception handler sees the state before and after the call`() {
        val body = """
            ${cipher()}
            ${generator()}
            ${genInit(128)}
            const/16 v5, 256
            :try_start
            invoke-virtual {v6, v5}, Ljavax/crypto/KeyGenerator;->init(I)V
            :try_end
            .catch Ljava/lang/Exception; {:try_start .. :try_end} :handler
            :go
            $generate
            $init
            return-void
            :handler
            move-exception v7
            goto :go
        """
        val use = findings(body, registers).filterIsInstance<AlgorithmUse>().single { it.sinkApi == "Cipher.getInstance" }
        assertEquals(null, use.params["keySize"])
    }

    @Test
    fun `only AES in a mode with one key takes the size`() {
        assertEquals(256, size(cipher("AES"), bytes(32), spec, init))
        assertEquals(null, size(cipher("AES/XTS/NoPadding"), bytes(32), spec, init), "XTS splits the key in two")
        assertEquals(null, size(cipher("Blowfish/CBC/PKCS5Padding"), bytes(16), spec, init))
        assertEquals(null, size(cipher().replace("const-string v0, \"AES/GCM/NoPadding\"", "move-object v0, v8"), bytes(16), spec, init))
    }

    @Test
    fun `KeyGenerator's own entry has no size when two inits differ`() {
        fun own(vararg b: String) = uses(b.joinToString("\n"), "KeyGenerator.getInstance").single().params["keySize"]
        assertEquals(ArgValue.Const("256"), own(generator(), genInit(256), generate))
        assertEquals(ArgValue.Runtime, own(generator(), genInit(128), genInit(256), generate))
    }

    @Test
    fun `KeyGenerator's own entry has no size when another init has no readable one`() {
        fun own(vararg b: String) = uses(b.joinToString("\n"), "KeyGenerator.getInstance").single().params["keySize"]
        val randomOnly = "invoke-virtual {v6, v8}, Ljavax/crypto/KeyGenerator;->init(Ljava/security/SecureRandom;)V"
        assertEquals(ArgValue.Runtime, own(generator(), genInit(256), randomOnly, generate))
        assertEquals(ArgValue.Runtime, own(generator(), randomOnly, genInit(256), generate))
        assertEquals(null, own(generator(), randomOnly, generate), "as before: no size named at all")
    }

    // ---- C02b: the size on the SecretKeySpec entry itself ------------------------------------------------------------

    /** The key sizes of the `SecretKeySpec` entries in [body], in order; null = not determined. */
    private fun specSizes(vararg body: String): List<Int?> =
        uses(body.joinToString("\n"), "SecretKeySpec").map { (it.params["keySize"] as? ArgValue.Const)?.v?.toInt() }

    private fun copy(n: Int) = "const/16 v5, $n\ninvoke-static {v8, v5}, Ljava/util/Arrays;->copyOf([BI)[B\nmove-result-object v3"

    @Test
    fun `a SecretKeySpec entry has the proven size, without any Cipher init`() {
        assertEquals(listOf<Int?>(128), specSizes(copy(16), spec))
        assertEquals(listOf<Int?>(256), specSizes(digest("SHA-256"), spec))
        assertEquals(listOf<Int?>(128, 256), specSizes(copy(16), spec, copy(32), spec))
        assertEquals(listOf<Int?>(256), specSizes(cipher(), copy(32), spec, init))
    }

    @Test
    fun `a SecretKeySpec entry takes its size from len, not from the array`() {
        fun part(len: String) = """
            const-string v4, "AES"
            const/4 v5, 0x0
            $len
            new-instance v2, Ljavax/crypto/spec/SecretKeySpec;
            invoke-direct {v2, v3, v5, v7, v4}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BIILjava/lang/String;)V
        """
        assertEquals(listOf<Int?>(128), specSizes(copy(32), part("const/16 v7, 16")))
        assertEquals(listOf<Int?>(null), specSizes(copy(32), part("move v7, v9")))
        assertEquals(listOf<Int?>(null), specSizes(copy(32), part("const/16 v7, 20")))
    }

    @Test
    fun `a SecretKeySpec entry of unknown length or with two paths that differ has no size`() {
        assertEquals(listOf<Int?>(null), specSizes("move-object v3, v8", spec))
        assertEquals(listOf<Int?>(null), specSizes(copy(20), spec), "not an AES key length")
        fun branches(a: Int, b: Int) = "if-eqz v9, :other\n${copy(a)}\ngoto :join\n:other\n${copy(b)}\n:join"
        assertEquals(listOf<Int?>(null), specSizes(branches(16, 32), spec))
        assertEquals(listOf<Int?>(256), specSizes(branches(32, 32), spec))
        assertEquals(listOf<Int?>(null), specSizes("move-object v3, v8\nif-eqz v9, :join\n${copy(32)}\n:join", spec))
    }

    @Test
    fun `only a SecretKeySpec named exactly AES takes the size`() {
        fun named(alg: String) = specSizes(copy(32), spec.replace("\"AES\"", "\"$alg\""))
        for (alg in listOf("HmacSHA256", "aes", "AES/GCM/NoPadding", "ChaCha20")) assertEquals(listOf<Int?>(null), named(alg), alg)
        val twoNames = """
            const-string v4, "AES"
            if-eqz v9, :join
            const-string v4, "HmacSHA256"
            :join
            new-instance v2, Ljavax/crypto/spec/SecretKeySpec;
            invoke-direct {v2, v3, v4}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V
        """
        assertEquals(listOf<Int?>(null), specSizes(copy(32), twoNames))
    }

    @Test
    fun `UTF-16 bytes of a literal are not counted`() {
        val literal = "const-string v3, \"Can4ry-Pa55w0rd!\"\nconst-string v5, \"CHARSET\"\n" +
            "invoke-virtual {v3, v5}, Ljava/lang/String;->getBytes(Ljava/lang/String;)[B\nmove-result-object v3"
        assertEquals(null, size(cipher(), literal.replace("CHARSET", "UTF-16"), spec, init))
        assertEquals(128, size(cipher(), literal.replace("CHARSET", "UTF-8"), spec, init))
    }

    @Test
    fun `a hash cut by copyOf has the length of the copy`() {
        val cut = "const/16 v5, 16\ninvoke-static {v3, v5}, Ljava/util/Arrays;->copyOf([BI)[B\nmove-result-object v3"
        assertEquals(128, size(cipher(), digest("SHA-256"), cut, spec, init))
    }

    @Test
    fun `an init after generateKey does not change the key already made`() {
        assertEquals(128, size(cipher(), generator(), genInit(128), generate, genInit(256), init))
    }

    @Test
    fun `a reused register gives the key it holds at the init`() {
        assertEquals(256, size(cipher(), bytes(16), spec, bytes(32), spec, init), "the key register")
        assertEquals(128, size(cipher(), bytes(16), spec, bytes(32), init), "the array register, after the key was made")
        assertEquals(null, size(cipher(), bytes(16), spec, "move-object v2, v8", init), "overwritten with an unknown key")
    }

    @Test
    fun `the step budget leaves the size unknown and the constants known`() {
        val body = listOf(cipher(), bytes(16), spec, init, "return-void").joinToString("\n")
        val dex = dev.cbomatic.fixtures.android.DexBuilder.let { it.dex(it.cls("Lcom/bank/T;", body = body, registers = registers)) }
        val instructions = DexIndexer.build(dex, "classes.dex").instructionCount
        val hit = mutableListOf<String>()
        val site = DexIndexer.build(dex, "classes.dex", constStepsPerMethod = instructions + 2, onConstBudget = { hit += it }).callSites.first()
        assertEquals(ArgValue.Const("AES/GCM/NoPadding") to null, site.resolvedArgs[0] to site.keyBits)
        // The constants are done, the sizes are not: that is said, once (F02g).
        assertEquals(listOf("Lcom/bank/T;->m()V"), hit)
    }
}
