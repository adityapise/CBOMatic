package dev.cbomatic.cli

import dev.cbomatic.fixtures.ZipBuilder
import java.nio.file.Files
import java.nio.file.Path
import javax.tools.ToolProvider
import kotlin.io.path.extension
import kotlin.io.path.invariantSeparatorsPathString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir

/** F02a: RSA is WEAK_NOW only where one place proves it; what could be weak is a CHECK row. */
class RsaProofTest {
    @TempDir
    lateinit var dir: Path

    private fun jar(sources: Map<String, String>): ByteArray {
        val work = Files.createTempDirectory(dir, "javac")
        // A name with dots is a class of its own package, any other one is in `t`.
        val files = sources.map { (qualified, body) ->
            val name = qualified.substringAfterLast('.')
            val pkg = qualified.substringBeforeLast('.', "t")
            val f = work.resolve("src/${pkg.replace('.', '/')}/$name.java")
            Files.createDirectories(f.parent)
            val imports = "package $pkg; import java.security.*; import java.security.spec.*; import javax.crypto.*; import java.math.BigInteger;\n"
            Files.writeString(f, "${imports}public class $name { $body }").toString()
        }
        val out = work.resolve("out")
        val args = listOf("--release", "17", "-d", out.toString()) + files
        check(ToolProvider.getSystemJavaCompiler().run(null, null, null, *args.toTypedArray()) == 0) { "javac failed" }
        val z = ZipBuilder()
        Files.walk(out).use { walk -> walk.filter { it.extension == "class" }.toList() }
            .associate { out.relativize(it).invariantSeparatorsPathString to Files.readAllBytes(it) }
            .toSortedMap().forEach { (n, b) -> z.add(n, b) }
        return z.build()
    }

    /** One scan: per rule ID the classes named as its evidence, and the asset names it sits on. */
    private class Hits(val classes: Map<String, Set<String>>, val names: Map<String, Set<String>>, val csv: String)

    private fun scan(vararg classes: Pair<String, String>): Hits {
        val input = Files.write(dir.resolve("lib.jar"), jar(classes.toMap()))
        val out = dir.resolve("out")
        val (code, rec) = CliFx.real(dir, "scan", input.toString(), "-o", out.toString(), "--format", "all,rbi", "--force")
        assertTrue(code == 0 || code == 4 || code == 5, "$code " + rec.errText + rec.out)
        val csv = Files.readString(out.resolve("internal/findings.csv"))
        val rows = csv.lines().filter { it.startsWith("alg:") || it.startsWith("\"alg:") }
        val rule = Regex(",((?:QV|WEAK|CHECK)-[A-Z0-9-]+),")
        val by = rows.groupBy { rule.find(it)?.groupValues?.get(1).orEmpty() }
        return Hits(
            by.mapValues { (_, r) -> r.flatMap { Regex("L(?:\\w+/)+(\\w+);->").findAll(it).map { m -> m.groupValues[1] } }.toSortedSet() },
            by.mapValues { (_, r) -> r.map { it.split(',')[1].trim('"') }.toSortedSet() },
            csv,
        )
    }

    private fun Hits.weakAndCheck(): Map<String, Set<String>> = classes.filterKeys { !it.startsWith("QV") }

    private fun cipher(transformation: String, mode: Int, key: String, data: String = "byte[] d", more: String = "") =
        "public byte[] f($key k, byte[] d$more) throws Exception { Cipher c = Cipher.getInstance(\"$transformation\"); c.init($mode, k); " +
            "return c.doFinal(${if (data == "byte[] d") "d" else data}); }"

    private val pkcs1 = "RSA/ECB/PKCS1Padding"
    private val raw = "RSA/ECB/NoPadding"
    private val text = "s.getBytes()"

    private fun sizes(vararg statements: String) =
        "public Object f(boolean b, int n) throws Exception { KeyPairGenerator k = KeyPairGenerator.getInstance(\"RSA\"); " +
            statements.joinToString(" ") + " return k.generateKeyPair(); }"

    // ---- key sizes --------------------------------------------------------------------------------------------

    @Test
    fun `1024 or 2048 in one expression is a CHECK row that names both`() {
        val h = scan("Ternary" to sizes("k.initialize(b ? 1024 : 2048);"))
        assertEquals(mapOf("CHECK-RSA-SIZE" to sortedSetOf("Ternary")), h.weakAndCheck(), h.csv)
        assertEquals(sortedSetOf("RSA (1024 or 2048)"), h.names["CHECK-RSA-SIZE"], h.csv)
    }

    @Test
    fun `a size below 2048 next to an unreadable one is a CHECK row`() {
        val h = scan("Param" to sizes("k.initialize(1024); if (b) k.initialize(n);"))
        assertEquals(mapOf("CHECK-RSA-SIZE" to sortedSetOf("Param")), h.weakAndCheck(), h.csv)
        assertEquals(sortedSetOf("RSA (1024 or unknown)"), h.names["CHECK-RSA-SIZE"], h.csv)
    }

    @Test
    fun `several sizes all below 2048 are weak, all from 2048 are not`() {
        val h = scan("Small" to sizes("k.initialize(512); if (b) k.initialize(1024);"), "Large" to sizes("k.initialize(b ? 2048 : 4096);"))
        assertEquals(mapOf("WEAK-RSA-LT2048" to sortedSetOf("Small")), h.weakAndCheck(), h.csv)
        assertEquals(sortedSetOf("RSA (512 or 1024)"), h.names["WEAK-RSA-LT2048"], h.csv)
        assertEquals(sortedSetOf("RSA (2048 or 4096)", "RSA (512 or 1024)"), h.names["QV-RSA"], h.csv)
    }

    private fun spec(n: Int) = "new RSAKeyGenParameterSpec($n, RSAKeyGenParameterSpec.F4)"

    private val builder = "new android.security.keystore.KeyGenParameterSpec.Builder(\"a\", 4)"

    @Test
    fun `a spec chosen by a branch is a CHECK row that names both sizes`() {
        val chosen = "b ? ${spec(896)} : ${spec(3072)}"
        for (statement in listOf(
            "k.initialize($chosen);",
            "AlgorithmParameterSpec s; if (b) s = ${spec(896)}; else s = ${spec(3072)}; k.initialize(s);",
            "AlgorithmParameterSpec s = ${spec(896)}; if (b) s = ${spec(3072)}; k.initialize(s);",
        )) {
            val h = scan("Chosen" to sizes(statement))
            assertEquals(mapOf("CHECK-RSA-SIZE" to sortedSetOf("Chosen")), h.weakAndCheck(), "$statement ${h.csv}")
            assertEquals(sortedSetOf("RSA (896 or 3072)"), h.names["CHECK-RSA-SIZE"], h.csv)
        }
    }

    @Test
    fun `specs below 2048 on both paths are weak`() {
        val h = scan("Small" to sizes("k.initialize(b ? ${spec(512)} : ${spec(1024)});"))
        assertEquals(mapOf("WEAK-RSA-LT2048" to sortedSetOf("Small")), h.weakAndCheck(), h.csv)
        assertEquals(sortedSetOf("RSA (512 or 1024)"), h.names["WEAK-RSA-LT2048"], h.csv)
    }

    @Test
    fun `a parameter spec next to a strong one is named, without a CHECK row`() {
        val h = scan(
            "Param" to "public Object f(boolean b, AlgorithmParameterSpec u) throws Exception { KeyPairGenerator k = " +
                "KeyPairGenerator.getInstance(\"RSA\"); k.initialize(b ? u : ${spec(3072)}); return k.generateKeyPair(); }",
        )
        assertEquals(emptyMap<String, Set<String>>(), h.weakAndCheck(), h.csv)
        assertEquals(sortedSetOf("RSA (3072 or unknown)"), h.names["QV-RSA"], h.csv)
    }

    @Test
    fun `an int or unknown is a CHECK row`() {
        val h = scan("Fallback" to sizes("k.initialize(n > 0 ? n : 1024);"))
        assertEquals(mapOf("CHECK-RSA-SIZE" to sortedSetOf("Fallback")), h.weakAndCheck(), h.csv)
        assertEquals(sortedSetOf("RSA (1024 or unknown)"), h.names["CHECK-RSA-SIZE"], h.csv)
    }

    @Test
    fun `a spec chosen inside a Keystore builder is a CHECK row`() {
        val stub = "public static class Builder { public Builder(String a, int p) {} " +
            "public Builder setAlgorithmParameterSpec(java.security.spec.AlgorithmParameterSpec s) { return this; } " +
            "public KeyGenParameterSpec build() { return null; } }"
        val h = scan(
            "android.security.keystore.KeyGenParameterSpec" to "$stub ",
            "InKeystore" to "public Object f(boolean b) throws Exception { KeyPairGenerator k = KeyPairGenerator.getInstance(\"RSA\", " +
                "\"AndroidKeyStore\"); k.initialize((AlgorithmParameterSpec) (Object) $builder.setAlgorithmParameterSpec(b ? ${spec(896)} : ${spec(3072)}).build()); " +
                "return k.generateKeyPair(); }",
        )
        assertEquals(setOf("InKeystore"), h.classes["CHECK-RSA-SIZE"], h.csv)
        assertEquals(sortedSetOf("RSA (896 or 3072)"), h.names["CHECK-RSA-SIZE"], h.csv)
    }

    @Test
    fun `two Keystore curves chosen by a branch put no P-256 into a bank file`() {
        val stub = "public static class Builder { public Builder(String a, int p) {} " +
            "public Builder setAlgorithmParameterSpec(java.security.spec.AlgorithmParameterSpec s) { return this; } " +
            "public KeyGenParameterSpec build() { return null; } }"
        fun made(curve: String) = "(AlgorithmParameterSpec) (Object) $builder.setAlgorithmParameterSpec(new ECGenParameterSpec(\"$curve\")).build()"
        scan(
            "android.security.keystore.KeyGenParameterSpec" to "$stub ",
            "InKeystore" to "public Object f(boolean b) throws Exception { KeyPairGenerator k = KeyPairGenerator.getInstance(\"EC\", " +
                "\"AndroidKeyStore\"); AlgorithmParameterSpec x = ${made("secp192r1")}; " +
                "AlgorithmParameterSpec y = ${made("secp384r1")}; k.initialize(b ? x : y); return k.generateKeyPair(); }",
        )
        val files = Files.list(dir.resolve("out/submission")).use { it.toList() }
        assertTrue(files.size > 3, "$files")
        for (file in files) {
            val text = Files.readString(file)
            assertTrue(listOf("P-256", "secp256r1", "prime256v1").none { it in text }, "$file ${text.lines().filter { "256" in it }.take(5)}")
        }
    }

    // ---- roles and places -------------------------------------------------------------------------------------

    @Test
    fun `PKCS1 encrypt with the private key is a signature`() {
        val h = scan(
            "ByParameter" to cipher(pkcs1, 1, "PrivateKey"),
            "ByReturn" to "public byte[] f(KeyPair p, byte[] d) throws Exception { Cipher c = Cipher.getInstance(\"$pkcs1\"); c.init(1, p.getPrivate()); return c.doFinal(d); }",
            "ByField" to "private PrivateKey k; public byte[] f(byte[] d) throws Exception { Cipher c = Cipher.getInstance(\"$pkcs1\"); c.init(1, k); return c.doFinal(d); }",
            "ByCast" to "public byte[] f(Key k, byte[] d) throws Exception { Cipher c = Cipher.getInstance(\"$pkcs1\"); c.init(1, (java.security.interfaces.RSAPrivateKey) k); return c.doFinal(d); }",
        )
        assertEquals(emptyMap<String, Set<String>>(), h.weakAndCheck(), h.csv)
    }

    @Test
    fun `an unknown key role keeps encrypt, an unknown mode gives no weak row`() {
        val h = scan(
            "UnknownRole" to cipher(pkcs1, 1, "Key"),
            "UnknownMode" to "public byte[] f(int m, PublicKey k, byte[] d) throws Exception { Cipher c = Cipher.getInstance(\"$pkcs1\"); c.init(m, k); return c.doFinal(d); }",
        )
        assertEquals(mapOf("WEAK-RSA-PKCS1V15-ENC" to sortedSetOf("UnknownRole")), h.weakAndCheck(), h.csv)
    }

    @Test
    fun `a decrypt-only place next to an encrypting one is not blamed`() {
        val h = scan("Encrypts" to cipher(pkcs1, 1, "PublicKey"), "Decrypts" to cipher(pkcs1, 2, "PrivateKey"))
        assertEquals(mapOf("WEAK-RSA-PKCS1V15-ENC" to sortedSetOf("Encrypts")), h.weakAndCheck(), h.csv)
        assertEquals(sortedSetOf("Decrypts", "Encrypts"), h.classes["QV-RSA"], h.csv)
    }

    // ---- raw RSA ----------------------------------------------------------------------------------------------

    @Test
    fun `NoPadding decrypt with the public key is a verification`() {
        val h = scan("Verify" to cipher(raw, 2, "PublicKey"))
        assertEquals(emptyMap<String, Set<String>>(), h.weakAndCheck(), h.csv)
    }

    @Test
    fun `a raw signature with its self-check is a CHECK row, not weak`() {
        val h = scan(
            "SelfCheck" to "public byte[] f(PrivateKey k, PublicKey p, byte[] d) throws Exception { Cipher c = Cipher.getInstance(\"$raw\"); " +
                "c.init(2, k); byte[] s = c.doFinal(d); c.init(1, p); c.doFinal(s); return s; }",
        )
        assertEquals(mapOf("CHECK-RSA-RAW" to sortedSetOf("SelfCheck")), h.weakAndCheck(), h.csv)
    }

    @Test
    fun `raw encryption of text and raw wrap are weak`() {
        val h = scan(
            "Text" to cipher(raw, 1, "PublicKey", text, ", String s"),
            "Wrap" to "public byte[] f(PublicKey k, SecretKey x) throws Exception { Cipher c = Cipher.getInstance(\"$raw\"); c.init(3, k); return c.wrap(x); }",
            "Literal" to "public byte[] f(PublicKey k) throws Exception { Cipher c = Cipher.getInstance(\"$raw\"); c.init(1, k); return c.doFinal(\"hello\".getBytes(\"UTF-8\")); }",
        )
        assertEquals(mapOf("WEAK-RSA-RAW" to sortedSetOf("Literal", "Text", "Wrap")), h.weakAndCheck(), h.csv)
    }

    @Test
    fun `raw encryption of other bytes or with the private key is a CHECK row`() {
        val h = scan(
            "Bytes" to cipher(raw, 1, "PublicKey"),
            "Private" to cipher(raw, 1, "PrivateKey", text, ", String s") +
                " public void g(PublicKey p, PrivateKey q, String s) throws Exception { Cipher c = Cipher.getInstance(\"$raw\"); c.init(1, p); c.doFinal(s.getBytes()); c.init(2, q); }",
        )
        // `Private.f` is a proven signature; `Private.g` uses the private key next to the encryption.
        assertEquals(mapOf("CHECK-RSA-RAW" to sortedSetOf("Bytes", "Private")), h.weakAndCheck(), h.csv)
    }

    @Test
    fun `bare RSA is raw on Android, a named provider other than BC is not`() {
        val bare = scan(
            "Bare" to cipher("RSA", 1, "PublicKey", text, ", String s"),
            "Bc" to "public byte[] f(PublicKey k, byte[] d) throws Exception { Cipher c = Cipher.getInstance(\"RSA\", \"BC\"); c.init(1, k); return c.doFinal(d); }",
            "Other" to "public byte[] f(PublicKey k, String s) throws Exception { Cipher c = Cipher.getInstance(\"RSA\", \"SunJCE\"); c.init(1, k); return c.doFinal(s.getBytes()); }",
        )
        // Bare and BC are one asset: each rule names its own place.
        assertEquals(mapOf("CHECK-RSA-RAW" to sortedSetOf("Bc"), "WEAK-RSA-RAW" to sortedSetOf("Bare")), bare.weakAndCheck(), bare.csv)
    }

    private fun Hits.row(rule: String): String = csv.lines().single { ",$rule," in it }

    private fun out(file: String): String = Files.readString(dir.resolve("out").resolve(file))

    @Test
    fun `a weak raw place does not hide an unproven one of the same asset`() {
        val h = scan("Text" to cipher(raw, 1, "PublicKey", text, ", String s"), "Bytes" to cipher(raw, 1, "PublicKey"))
        assertEquals(mapOf("CHECK-RSA-RAW" to sortedSetOf("Bytes"), "WEAK-RSA-RAW" to sortedSetOf("Text")), h.weakAndCheck(), h.csv)
    }

    @Test
    fun `a weak library place does not hide the app's own place`() {
        val h = scan(
            "com.app.AppBytes" to cipher(raw, 1, "PublicKey"),
            "com.dropbox.core.LibText" to cipher(raw, 1, "PublicKey", text, ", String s"),
        )
        assertEquals(mapOf("CHECK-RSA-RAW" to sortedSetOf("AppBytes"), "WEAK-RSA-RAW" to sortedSetOf("LibText")), h.weakAndCheck(), h.csv)
        assertTrue(",vendor-now," in h.row("CHECK-RSA-RAW"), h.csv)
        assertTrue(",library-owner," in h.row("WEAK-RSA-RAW"), h.csv)
    }

    @Test
    fun `an unreadable mode after a proven signature is a CHECK row`() {
        val h = scan(
            "Later" to "public byte[] f(int m, PrivateKey k, PublicKey p, byte[] d) throws Exception { Cipher c = Cipher.getInstance(\"$raw\"); " +
                "c.init(1, k); c.doFinal(d); c.init(m, p); return c.doFinal(d); }",
        )
        assertEquals(mapOf("CHECK-RSA-RAW" to sortedSetOf("Later")), h.weakAndCheck(), h.csv)
    }

    @Test
    fun `one place is never weak and to check at once`() {
        val h = scan(
            "Both" to "public byte[] f(int m, PublicKey p, Key k, String s, byte[] d) throws Exception { Cipher c = Cipher.getInstance(\"$raw\"); " +
                "c.init(1, p); c.doFinal(s.getBytes()); c.init(m, k); return c.doFinal(d); }",
        )
        assertEquals(mapOf("WEAK-RSA-RAW" to sortedSetOf("Both")), h.weakAndCheck(), h.csv)
        assertTrue("To check" !in annexRow4, annexRow4)
    }

    @Test
    fun `the RBI row says that a name rated weak is to check in other places`() {
        scan(
            "Text" to cipher(raw, 1, "PublicKey", text, ", String s"), "Bytes" to cipher(raw, 1, "PublicKey"),
            "Mixed" to sizes("k.initialize(b ? 1024 : 4096);"),
        )
        val open = annexRow4.substringAfter("To check, not proven weak: ", "")
        assertEquals(1, Regex(" \\(other places\\)").findAll(open).count(), annexRow4)
        assertTrue("RSA (1024 or 4096)" in open && "RSA (1024 or 4096) (other places)" !in open, annexRow4)
    }

    @Test
    fun `a raw signature over text is a CHECK row`() {
        val h = scan("SignText" to cipher(raw, 1, "PrivateKey", text, ", String s"), "SignBytes" to cipher(raw, 1, "PrivateKey"))
        assertEquals(mapOf("CHECK-RSA-RAW" to sortedSetOf("SignText")), h.weakAndCheck(), h.csv)
    }

    // ---- what the outputs say ---------------------------------------------------------------------------------

    @Test
    fun `RSASSA-PSS keeps its size list`() {
        fun pss(sizes: String) = "public Object f(boolean b) throws Exception { KeyPairGenerator k = KeyPairGenerator.getInstance(\"RSASSA-PSS\"); " +
            "k.initialize($sizes); return k.generateKeyPair(); }"
        val h = scan("Small" to pss("b ? 512 : 1024"), "Mixed" to pss("b ? 1024 : 4096"))
        assertEquals(mapOf("CHECK-RSA-SIZE" to sortedSetOf("Mixed"), "WEAK-RSA-LT2048" to sortedSetOf("Small")), h.weakAndCheck(), h.csv)
        assertEquals(sortedSetOf("RSA-PSS (512 or 1024)"), h.names["WEAK-RSA-LT2048"], h.csv)
        assertEquals(sortedSetOf("RSA-PSS (1024 or 4096)"), h.names["CHECK-RSA-SIZE"], h.csv)
    }

    @Test
    fun `the report names only the proving places on the hit line`() {
        scan("Encrypts" to cipher(pkcs1, 1, "PublicKey"), "Decrypts" to cipher(pkcs1, 2, "PrivateKey"))
        for (file in listOf("internal/report.md", "internal/report.html")) {
            val lines = out(file).replace("\\", "").lines().flatMap { it.split("</li>") }.filter { "WEAK-RSA-PKCS1V15-ENC" in it && "padding-oracle" in it }
            assertTrue(lines.isNotEmpty() && lines.all { "Found at: " in it && "Encrypts" in it && "Decrypts" !in it }, "$file $lines")
        }
    }

    private fun sizeNote(statement: String): Pair<Hits, String> {
        val h = scan("Sizes" to sizes(statement))
        return h to out("internal/report.md").replace("\\", "")
    }

    private val annexRow4 get() = out("internal/rbi-annex-v.csv").lines().single { "rated weak by" in it.lowercase() }

    @Test
    fun `sizes that are all below 2048 are not called uncertain`() {
        val (h, report) = sizeNote("k.initialize(b ? 512 : 1024);")
        assertEquals(mapOf("WEAK-RSA-LT2048" to sortedSetOf("Sizes")), h.weakAndCheck(), h.csv)
        assertTrue("the scan cannot tell which one is used, but all are below 2048 bits" in report, report)
        assertTrue("RSA-SIZE-MAY-BE-WEAK" !in report, report)
        assertTrue("RSA (512 or 1024)" in annexRow4 && "To check" !in annexRow4, annexRow4)
    }

    @Test
    fun `mixed and unreadable sizes are to check in the note, the rule and the RBI row`() {
        for ((statement, name) in listOf("k.initialize(b ? 1024 : 4096);" to "RSA (1024 or 4096)", "k.initialize(1024); if (b) k.initialize(n);" to "RSA (1024 or unknown)")) {
            val (h, report) = sizeNote(statement)
            assertEquals(mapOf("CHECK-RSA-SIZE" to sortedSetOf("Sizes")), h.weakAndCheck(), h.csv)
            assertTrue("RSA-SIZE-MAY-BE-WEAK" in report && "all are below" !in report, report)
            assertTrue("No asset rated weak" in annexRow4 && "To check, not proven weak: $name." in annexRow4, annexRow4)
        }
    }

    @Test
    fun `bare RSA with BC and other bytes is a CHECK row`() {
        val h = scan("Bc" to "public byte[] f(PublicKey k, byte[] d) throws Exception { Cipher c = Cipher.getInstance(\"RSA\", \"BC\"); c.init(1, k); return c.doFinal(d); }")
        assertEquals(mapOf("CHECK-RSA-RAW" to sortedSetOf("Bc")), h.weakAndCheck(), h.csv)
        // findings.csv has no message column.
        val report = Files.readString(dir.resolve("out/internal/report.md")).replace("\\", "")
        assertTrue("without a padding name means no padding" in report, report)
    }

    // ---- the cap and many other notes -------------------------------------------------------------------------

    @Test
    fun `a proof survives more than 1000 decrypting places and many other notes`() {
        val decrypt = (0 until 1100).joinToString(" ") {
            "public byte[] f$it(PrivateKey k, byte[] d) throws Exception { Cipher c = Cipher.getInstance(\"$pkcs1\"); c.init(2, k); return c.doFinal(d); }"
        }
        val aes = (0 until 30).joinToString(" ") {
            "public Object g$it(boolean b) throws Exception { KeyGenerator k = KeyGenerator.getInstance(\"AES\"); k.init(${130 + it}); if (b) k.init(128); return k; }"
        }
        val h = scan(
            "ADecrypts" to decrypt, "BNotes" to aes, "ZEncrypts" to cipher(pkcs1, 1, "PublicKey"),
            "ZSizes" to sizes("k.initialize(1024); if (b) k.initialize(n);"), "ZSpecs" to sizes("k.initialize(b ? ${spec(896)} : ${spec(3072)});"),
        )
        assertEquals(
            mapOf("CHECK-RSA-SIZE" to sortedSetOf("ZSizes", "ZSpecs"), "WEAK-RSA-PKCS1V15-ENC" to sortedSetOf("ZEncrypts")),
            h.weakAndCheck().filterKeys { "RSA" in it }, h.csv.take(2000),
        )
        for (file in listOf("submission/cbom.cdx.json", "submission/submission.html")) {
            val out = Files.readString(dir.resolve("out").resolve(file)).replace("&#40;", "(").replace("&#41;", ")")
            assertTrue("RSA (1024 or unknown)" in out && "WEAK-RSA-PKCS1V15-ENC" in out || file.endsWith("html") && "RSA (1024 or unknown)" in out, file)
            assertTrue("RSA (896 or 3072)" in out, file)
        }
    }

    // ---- F02c: constant keys and the F02a rest ----------------------------------------------------------------

    @Test
    fun `a constant 1024-bit SPKI makes the OAEP row weak`() {
        val key = java.security.KeyPairGenerator.getInstance("RSA").apply { initialize(1024) }.generateKeyPair().public.encoded
        val base64 = java.util.Base64.getEncoder().encodeToString(key)
        val h = scan(
            "Pinned" to "public byte[] f(byte[] d) throws Exception { PublicKey k = KeyFactory.getInstance(\"RSA\").generatePublic(" +
                "new X509EncodedKeySpec(java.util.Base64.getDecoder().decode(\"$base64\"))); " +
                "Cipher c = Cipher.getInstance(\"RSA/ECB/OAEPWithSHA-256AndMGF1Padding\"); c.init(1, k); return c.doFinal(d); }",
        )
        assertEquals(sortedSetOf("Pinned"), h.classes["WEAK-RSA-LT2048"], h.csv)
        // The row of the call itself has the size, not only the row of the key in the file.
        assertTrue("RSA-OAEP-SHA-256-MGF1-SHA-256-1024" in h.names["WEAK-RSA-LT2048"].orEmpty(), h.csv)
    }

    @Test
    fun `bare RSA with a provider that cannot be read is a CHECK row`() {
        fun f(key: String) = "public byte[] f($key k, byte[] d, String p) throws Exception { Cipher c = Cipher.getInstance(\"RSA\", p); " +
            "c.init(1, k); return c.doFinal(d); }"
        val h = scan("Encrypts" to f("PublicKey"), "Signs" to f("PrivateKey"))
        assertEquals(mapOf("CHECK-RSA-RAW" to sortedSetOf("Encrypts")), h.weakAndCheck(), h.csv)
        // Whether this call adds padding is not known, and the text says so.
        val report = out("internal/report.md").replace("\\", "")
        assertTrue("The provider is not certain, so the scan cannot tell whether this call adds padding." in report, report)
        assertTrue("adds no padding itself" !in report && "means no padding" !in report, report)
    }

    @Test
    fun `a constant RSAPublicKeySpec of 1024 bits is weak`() {
        val h = scan(
            "Spec" to "public Object f() throws Exception { RSAPublicKeySpec s = new RSAPublicKeySpec(" +
                "new BigInteger(\"c${"7".repeat(254)}1\", 16), BigInteger.valueOf(65537)); return KeyFactory.getInstance(\"RSA\").generatePublic(s); }",
        )
        assertEquals(sortedSetOf("Spec"), h.classes["WEAK-RSA-LT2048"], h.csv)
    }

    @Test
    fun `the old Keystore builder with 1024 bits is weak`() {
        // Stand-ins for the two Android classes, so that javac can compile the call.
        val builder = "public static class Builder { public Builder(Object c) {} public Builder setKeySize(int n) { return this; } " +
            "public KeyPairGeneratorSpec build() { return null; } }"
        val h = scan(
            "android.security.KeyPairGeneratorSpec" to builder.let { "$it public static KeyPairGeneratorSpec of() { return null; }" }
                .let { "$it public static abstract class Base implements AlgorithmParameterSpec {}" },
            "Old" to "public Object f(Object c) throws Exception { KeyPairGenerator k = KeyPairGenerator.getInstance(\"RSA\", \"AndroidKeyStore\"); " +
                "k.initialize((AlgorithmParameterSpec) (Object) new android.security.KeyPairGeneratorSpec.Builder(c).setKeySize(1024).build()); " +
                "return k.generateKeyPair(); }",
        )
        assertEquals(sortedSetOf("Old"), h.classes["WEAK-RSA-LT2048"], h.csv)
    }

    @Test
    fun `a cipher given to another method after a signature is a CHECK row`() {
        fun f(then: String) = "public byte[] f(PrivateKey k, byte[] d) throws Exception { Cipher c = Cipher.getInstance(\"$raw\"); " +
            "c.init(1, k); $then return c.doFinal(d); } static void other(Cipher c) {}"
        val h = scan("Handed" to f("other(c);"), "Kept" to f("java.util.Objects.requireNonNull(c);"))
        assertEquals(mapOf("CHECK-RSA-RAW" to sortedSetOf("Handed")), h.weakAndCheck(), h.csv)
    }

    @Test
    fun `a key from KeyStore getKey without a cast is no private key`() {
        val h = scan(
            "Stored" to "public byte[] f(KeyStore s, String t) throws Exception { Cipher c = Cipher.getInstance(\"$raw\"); " +
                "c.init(1, s.getKey(\"a\", null)); return c.doFinal(t.getBytes()); }",
        )
        assertEquals(mapOf("WEAK-RSA-RAW" to sortedSetOf("Stored")), h.weakAndCheck(), h.csv)
    }

    // ---- F02l: the cases of tools/crosscheck/README.md ----------------------------------------------------------------

    private val modulus = "new BigInteger(\"c${"7".repeat(254)}1\", 16)"

    private fun spkiBytes(): String = java.util.Base64.getEncoder().encodeToString(
        java.security.KeyPairGenerator.getInstance("RSA").apply { initialize(1024) }.generateKeyPair().public.encoded,
    )

    /** Every RSA asset of the scan. */
    private fun Hits.rsa(): Set<String> = names["QV-RSA"].orEmpty()

    @Test
    fun `C01 a factory with a constant modulus spec has its size and there is no second RSA row`() {
        val h = scan("C01" to "public Object f() throws Exception { return KeyFactory.getInstance(\"RSA\").generatePublic(" +
            "new RSAPublicKeySpec($modulus, new BigInteger(\"65537\"))); }")
        assertEquals(setOf("RSA-1024"), h.rsa(), h.csv)
    }

    @Test
    fun `C02 a factory with constant SPKI bytes has its size and there is no second RSA row`() {
        val h = scan("C02" to "public Object f() throws Exception { return KeyFactory.getInstance(\"RSA\").generatePublic(" +
            "new X509EncodedKeySpec(java.util.Base64.getDecoder().decode(\"${spkiBytes()}\"))); }")
        assertEquals(setOf("RSA-1024"), h.rsa(), h.csv)
    }

    @Test
    fun `C03 the same before an OAEP call`() {
        val h = scan("C03" to "public byte[] f(byte[] d) throws Exception { PublicKey k = KeyFactory.getInstance(\"RSA\").generatePublic(" +
            "new X509EncodedKeySpec(java.util.Base64.getDecoder().decode(\"${spkiBytes()}\"))); " +
            "Cipher c = Cipher.getInstance(\"RSA/ECB/OAEPWithSHA-256AndMGF1Padding\"); c.init(1, k); return c.doFinal(d); }")
        assertEquals(setOf("RSA-1024", "RSA-OAEP-SHA-256-MGF1-SHA-256-1024"), h.rsa(), h.csv)
    }

    @Test
    fun `C05 a spec with run-time values is RSA when the factory name comes from the caller`() {
        val h = scan("C05" to "public Object f(String n, RSAPublicKeySpec s) throws Exception { return KeyFactory.getInstance(n)" +
            ".generatePublic(new RSAPublicKeySpec(s.getModulus(), s.getPublicExponent())); }")
        assertEquals(setOf("RSA"), h.rsa(), h.csv)
        assertTrue("C05" in h.classes["QV-RSA"].orEmpty(), h.csv)
    }

    @Test
    fun `a constant CRT key spec is a shipped key and no output holds its numbers`() {
        val secret = "5${"9".repeat(254)}3"
        val h = scan("Crt" to "public Object f() throws Exception { BigInteger x = BigInteger.ONE; return new RSAPrivateCrtKeySpec($modulus, " +
            "new BigInteger(\"10001\", 16), new BigInteger(\"$secret\", 16), x, x, x, x, x); }")
        val files = Files.walk(dir.resolve("out")).use { walk -> walk.filter(Files::isRegularFile).toList() }
        assertTrue(files.none { f -> String(Files.readAllBytes(f), Charsets.ISO_8859_1).let { secret in it || "7".repeat(64) in it } }, h.csv)
        assertTrue(Files.readString(dir.resolve("out/internal/report.md")).lowercase().contains("private key"), h.csv)
    }
}
