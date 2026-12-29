package dev.cbomatic.cli

import dev.cbomatic.fixtures.ZipBuilder
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipInputStream
import javax.tools.ToolProvider
import kotlin.io.path.extension
import kotlin.io.path.invariantSeparatorsPathString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.io.TempDir

/** F02f: what a Keystore EC key is called in the files a bank gets. */
class EcKeystoreTest {
    @TempDir
    lateinit var dir: Path

    private val builderStub = "public static class Builder { public Builder(String a, int p) {} " +
        "public Builder setAlgorithmParameterSpec(java.security.spec.AlgorithmParameterSpec s) { return this; } " +
        "public Builder setKeySize(int n) { return this; } public KeyGenParameterSpec build() { return null; } }"

    private val builder = "new android.security.keystore.KeyGenParameterSpec.Builder(\"a\", 4)"

    private fun spec(curve: String) = ".setAlgorithmParameterSpec(new ECGenParameterSpec(\"$curve\"))"

    private fun keystore(setters: String, params: String = "") =
        "public Object f($params) throws Exception { KeyPairGenerator k = KeyPairGenerator.getInstance(\"EC\", \"AndroidKeyStore\"); " +
            "k.initialize((AlgorithmParameterSpec) (Object) $builder$setters.build()); return k.generateKeyPair(); }"

    private fun plain(argument: String) = "public Object f() throws Exception { KeyPairGenerator k = KeyPairGenerator.getInstance(\"EC\"); " +
        "k.initialize($argument); return k.generateKeyPair(); }"

    private fun jar(sources: Map<String, String>): ByteArray {
        val work = Files.createTempDirectory(dir, "javac")
        val files = sources.map { (qualified, body) ->
            val name = qualified.substringAfterLast('.')
            val pkg = qualified.substringBeforeLast('.', "t")
            val f = work.resolve("src/${pkg.replace('.', '/')}/$name.java")
            Files.createDirectories(f.parent)
            Files.writeString(f, "package $pkg; import java.security.*; import java.security.spec.*; public class $name { $body }").toString()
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

    /** One component of the CBOM: its name, bomRef and the size it states. */
    private data class Item(val name: String, val ref: String, val type: String, val size: String?, val curve: String?)

    private class Scan(val out: Path, val items: List<Item>) {
        val algorithms = items.filter { it.type == "algorithm" }
        val keys = items.filter { it.type == "related-crypto-material" }
    }

    private fun scan(body: String, label: String = "one"): Scan {
        val sources = mapOf("android.security.keystore.KeyGenParameterSpec" to "$builderStub ", "Use" to body)
        val input = Files.write(dir.resolve("$label.jar"), jar(sources))
        val out = dir.resolve("out-$label")
        val (code, rec) = CliFx.real(dir, "scan", input.toString(), "-o", out.toString(), "--format", "all,rbi", "--force", launcher = OpenLibraryScan)
        assertTrue(code == 0 || code == 4 || code == 5, "$code " + rec.errText + rec.out)
        val root = Json.parseToJsonElement(Files.readString(out.resolve("submission/cbom.cdx.json"))).jsonObject
        val items = root.getValue("components").jsonArray.map { it.jsonObject }.filter { "cryptoProperties" in it }.map { c ->
            val crypto = c.getValue("cryptoProperties").jsonObject
            val algorithm = crypto["algorithmProperties"] as JsonObject?
            val material = crypto["relatedCryptoMaterialProperties"] as JsonObject?
            fun JsonObject?.text(k: String) = this?.get(k)?.jsonPrimitive?.content
            Item(
                c.text("name")!!, c.text("bom-ref")!!, crypto.text("assetType")!!,
                material.text("size") ?: algorithm.text("parameterSetIdentifier"), algorithm.text("ellipticCurve"),
            )
        }
        return Scan(out, items)
    }

    /** The text of every file of [out], the workbook's parts included. */
    private fun texts(out: Path): Map<String, String> = Files.walk(out).use { walk -> walk.filter { Files.isRegularFile(it) }.toList() }
        .flatMap { file ->
            if (file.extension != "xlsx") return@flatMap listOf("$file" to Files.readString(file, Charsets.ISO_8859_1))
            ZipInputStream(Files.newInputStream(file)).use { zip ->
                generateSequence { zip.nextEntry }.map { "$file!${it.name}" to zip.readBytes().toString(Charsets.ISO_8859_1) }.toList()
            }
        }.toMap()

    @Test
    fun `a P-384 Keystore key is P-384 with 384 bits in every file`() {
        val s = scan(keystore(spec("secp384r1")))
        assertEquals(listOf("EC-P-384"), s.algorithms.map { it.name }, "${s.items}")
        assertEquals(listOf("384"), s.keys.map { it.size }, "${s.items}")
        val files = texts(s.out)
        assertTrue(files.size > 5, "${files.keys}")
        for ((file, text) in files) {
            for (wrong in listOf("P-256", "256 bits", "secp256r1", "prime256v1")) {
                val at = text.indexOf(wrong)
                assertTrue(at < 0, "$file: ${text.substring(maxOf(0, at - 100), minOf(text.length, at + 100))}")
            }
        }
        for (file in listOf("cbom.cdx.json", "rbi", "csv")) assertTrue(files.any { (name, text) -> file in name && "384" in text }, file)
        assertEquals(s.algorithms.map { it.ref }, scan(plain("384"), "plain").algorithms.map { it.ref })
    }

    @Test
    fun `a spec that cannot be read gives EC without a size`() {
        val s = scan(keystore(".setAlgorithmParameterSpec(u)", "AlgorithmParameterSpec u"))
        assertEquals(listOf("EC" to null), s.algorithms.map { it.name to it.curve }, "${s.items}")
        assertEquals(listOf<String?>(null), s.keys.map { it.size }, "${s.items}")
    }

    @Test
    fun `ed25519 gives one Curve25519 key without a size`() {
        val s = scan(keystore(spec("ed25519")))
        assertEquals(listOf("EC-Curve25519"), s.algorithms.map { it.name }, "${s.items}")
        assertEquals(listOf<String?>(null), s.keys.map { it.size }, "${s.items}")
    }

    @Test
    fun `P-192 from a spec is weak, P-224 is not`() {
        for ((curve, weak) in listOf("secp192r1" to true, "secp224r1" to false)) {
            for ((label, body) in listOf("spec-$curve" to plain("new ECGenParameterSpec(\"$curve\")"), "store-$curve" to keystore(spec(curve)))) {
                val s = scan(body, label)
                val name = if (weak) "EC-P-192" else "EC-P-224"
                assertEquals(listOf(name), s.algorithms.map { it.name }, "$label ${s.items}")
                assertEquals(weak, "WEAK-EC-LT224" in Files.readString(s.out.resolve("internal/findings.csv")), label)
            }
        }
        assertEquals(scan(plain("192"), "i192").algorithms.map { it.ref }, scan(plain("new ECGenParameterSpec(\"secp192r1\")"), "s192").algorithms.map { it.ref })
    }

    @Test
    fun `a P-256 spec keeps the rows of the platform default`() {
        val spec = scan(keystore(spec("secp256r1")), "spec")
        val default = scan(keystore(""), "default")
        assertEquals(listOf("EC-P-256"), default.algorithms.map { it.name })
        assertEquals(default.items.map { it.name to it.ref }, spec.items.map { it.name to it.ref })
        assertEquals(listOf("256"), spec.keys.map { it.size })
    }

    @Test
    fun `an unknown curve name keeps its name and gets no size`() {
        val s = scan(keystore(spec("brainpoolP384r1")))
        assertEquals(listOf("EC" to null), s.algorithms.map { it.name to it.curve }, "${s.items}")
        assertEquals(listOf<String?>(null), s.keys.map { it.size }, "${s.items}")
        assertTrue("brainpoolP384r1" in Files.readString(s.out.resolve("submission/cbom.cdx.json")))
    }

    @Test
    fun `setKeySize 256 next to secp384r1 never shows P-384 with 256 bits`() {
        val s = scan(keystore(".setKeySize(256)" + spec("secp384r1")))
        assertEquals(listOf("EC-P-384"), s.algorithms.map { it.name }, "${s.items}")
        assertEquals(listOf("384"), s.keys.map { it.size }, "${s.items}")
        assertTrue(texts(s.out).values.none { "256 bits" in it })
    }
}
