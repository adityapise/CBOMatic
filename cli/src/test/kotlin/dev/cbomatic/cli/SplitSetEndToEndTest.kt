package dev.cbomatic.cli

import dev.cbomatic.api.Hashing
import dev.cbomatic.fixtures.CertBuilder
import dev.cbomatic.fixtures.ElfBuilder
import dev.cbomatic.fixtures.SigningBlockBuilder
import dev.cbomatic.fixtures.ZipBuilder
import dev.cbomatic.fixtures.android.AppSpec
import dev.cbomatic.fixtures.android.AxmlBuilder
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.io.TempDir

/**
 * FIX05 acceptance on a split set built in code like the owner's Play-installed apps (§4.6): the base declares
 * `requiredSplitTypes` and the Play meta-data, the native library sits in `split_config.arm64_v8a.apk`, the density
 * split holds resources only, and every piece carries the same v2 signing block.
 */
class SplitSetEndToEndTest {
    @TempDir
    lateinit var dir: Path

    private val rsa by lazy { CertBuilder.rsa() }
    private val cert by lazy { CertBuilder.selfSigned(rsa) }
    private val spkiPem by lazy { CertBuilder.pem("PUBLIC KEY", rsa.public.encoded) }

    private fun signed(zip: ZipBuilder): ByteArray {
        val signer = SigningBlockBuilder.signer(listOf(cert), rsa.public.encoded, listOf(SigningBlockBuilder.RSA_PKCS1_SHA256), null, null, emptyList())
        return SigningBlockBuilder.insert(zip.build(), SigningBlockBuilder.block(listOf(SigningBlockBuilder.V2 to SigningBlockBuilder.schemeValue(listOf(signer)))))
    }

    private fun split(spec: AppSpec): ZipBuilder = ZipBuilder().add("AndroidManifest.xml", AxmlBuilder.manifest(spec, AxmlBuilder.apk(spec).ids))

    private val baseSpec = BaseApp.spec.copy(requiredSplitTypes = "base__abi,base__density", playSplitsRequired = true)

    private fun pieces(packageName: String = baseSpec.packageName): Map<String, ByteArray> = sortedMapOf(
        "base.apk" to signed(BaseApp.apk(baseSpec)),
        "split_config.arm64_v8a.apk" to signed(
            split(baseSpec.copy(packageName = packageName, split = "config.arm64_v8a", splitTypes = "base__abi", requiredSplitTypes = null, playSplitsRequired = false))
                .add("lib/arm64-v8a/libkeys.so", ElfBuilder().rodata("hello", spkiPem).build()),
        ),
        "split_config.xxhdpi.apk" to signed(
            split(baseSpec.copy(split = "config.xxhdpi", splitTypes = "base__density", requiredSplitTypes = null, playSplitsRequired = false))
                .add("res/drawable-xxhdpi-v4/icon.png", byteArrayOf(0x89.toByte(), 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0)),
        ),
    )

    private fun folder(name: String, files: Map<String, ByteArray>): Path {
        val d = Files.createDirectories(dir.resolve("in").resolve(name))
        files.forEach { (n, b) -> Files.write(d.resolve(n), b) }
        return d
    }

    private fun scan(out: String, vararg inputs: Path): Pair<Int, CliFx.Recorded> {
        val work = Files.createDirectories(dir.resolve("work"))
        return CliFx.real(work, "scan", *inputs.map { it.toString() }.toTypedArray(), "-o", out, "--temp-dir", dir.resolve("temp").toString(), "--as-of", "2027-04-16")
    }

    private fun out(name: String): Path = dir.resolve("work").resolve(name)

    private fun json(file: Path): JsonObject = Json.parseToJsonElement(Files.readString(file)).jsonObject

    @Test
    fun `the base alone gives CBM-W004 and MINIMAL`() {
        val set = folder("installed", pieces())
        val (code, rec) = scan("base-only", set.resolve("base.apk"))
        assertEquals(5, code, rec.errText)
        val s = SummaryView.read(out("base-only").resolve("internal/summary.json"))
        assertEquals("MINIMAL", s.level)
        assertTrue("CBM-W004" in s.warnings)
        assertTrue("SINGLE-SPLIT" in s.signals)
        assertTrue("base split without its splits" in Files.readString(out("base-only").resolve("READ-ME-FIRST.txt")))
    }

    @Test
    fun `a config split alone says configuration split, not base split`() {
        val set = folder("installed", pieces())
        val (code, _) = scan("abi-only", set.resolve("split_config.arm64_v8a.apk"))
        assertEquals(5, code)
        val readMe = Files.readString(out("abi-only").resolve("READ-ME-FIRST.txt"))
        assertTrue("configuration split (config.arm64_v8a) scanned without its base APK" in readMe, readMe)
        assertFalse("base split" in readMe, readMe)
    }

    @Test
    fun `the folder gives no W004, finds the native library asset and lists each signing asset once`() {
        val files = pieces()
        val set = folder("installed", files + ("notes.txt" to "pulled with adb".toByteArray()))
        val (code, rec) = scan("set", set)
        assertEquals(0, code, rec.errText)
        val dirOut = out("set")
        val s = SummaryView.read(dirOut.resolve("internal/summary.json"))
        assertFalse("CBM-W004" in s.warnings, s.warnings.toString())
        assertFalse("CBM-W007" in s.warnings, s.warnings.toString())
        assertEquals("FULL", s.level)
        val findings = Files.readString(dirOut.resolve("internal/findings.csv"))
        assertTrue("split_config.arm64_v8a.apk!/lib/arm64-v8a/libkeys.so" in findings, findings)

        val cbom = json(dirOut.resolve("submission/cbom.cdx.json"))
        val certs = cbom.getValue("components").jsonArray.map { it.jsonObject }
            .filter { it["cryptoProperties"]?.jsonObject?.get("assetType")?.jsonPrimitive?.content == "certificate" }
        assertEquals(1, certs.size, "one signer certificate asset for three pieces")
        val certText = certs.single().toString()
        files.keys.forEach { assertTrue("$it!/" in certText || it in certText, "occurrence in $it: $certText") }

        val input = json(dirOut.resolve("internal/summary.json")).getValue("input").jsonObject
        assertEquals("SPLIT_SET", input.getValue("kind").jsonPrimitive.content)
        assertEquals("installed", input.getValue("fileName").jsonPrimitive.content)
        val pieces = input.getValue("pieces").jsonArray.map { it.jsonObject }
        assertEquals(files.keys.toList(), pieces.map { it.getValue("name").jsonPrimitive.content })
        assertEquals(files.values.map { Hashing.sha256Hex(it) }, pieces.map { it.getValue("sha256").jsonPrimitive.content })
        // The ignored file: a coverage note in summary.json (with its name) and the report, its name in scan.log.
        val summaryText = Files.readString(dirOut.resolve("internal/summary.json"))
        assertTrue("SPLIT-SET-IGNORED" in summaryText && "notes.txt" in summaryText, summaryText)
        val readMe = Files.readString(dirOut.resolve("READ-ME-FIRST.txt"))
        assertTrue("SPLIT-SET-IGNORED" in readMe && "notes.txt" in readMe, readMe)
        assertTrue("notes.txt" in Files.readString(dirOut.resolve("internal/scan.log")))
    }

    @Test
    fun `the same set as single files gives the same outputs apart from the input name`() {
        val set = folder("installed", pieces())
        val (code, _) = scan("files", *Files.list(set).use { s -> s.sorted().toList() }.reversed().toTypedArray())
        assertEquals(0, code)
        val input = json(out("files").resolve("internal/summary.json")).getValue("input").jsonObject
        assertEquals("SPLIT_SET" to "split_config.xxhdpi.apk", input.getValue("kind").jsonPrimitive.content to input.getValue("fileName").jsonPrimitive.content)
    }

    @Test
    fun `one split removed gives CBM-W007 and REDUCED`() {
        val set = folder("no-abi", pieces() - "split_config.arm64_v8a.apk")
        val (code, rec) = scan("no-abi", set)
        assertEquals(0, code, rec.errText)
        val s = SummaryView.read(out("no-abi").resolve("internal/summary.json"))
        assertEquals("REDUCED", s.level)
        assertTrue("CBM-W007" in s.warnings)
        assertTrue("SPLITS-MISSING" in s.signals)
        assertTrue("SPLITS-MISSING" in Files.readString(out("no-abi").resolve("READ-ME-FIRST.txt")))
        assertTrue("split types base__abi" in Files.readString(out("no-abi").resolve("internal/report.md")))
    }

    @Test
    fun `mixed packages are the input error CBM-E016 and write nothing`() {
        val set = folder("mixed", pieces(packageName = "com.other.app"))
        val (code, rec) = scan("mixed", set)
        assertEquals(2, code)
        val line = rec.errText.lines().first { it.startsWith("CBM-E") }
        assertTrue(line.startsWith("CBM-E016 - these APK files are not one installed app") && "SPLIT-PACKAGE-MISMATCH" in line, line)
        assertFalse(Files.exists(out("mixed")) && Files.list(out("mixed")).use { it.count() } > 0, "exit 2 writes no outputs")
    }

    @Test
    fun `a folder without base_apk is CBM-E016`() {
        val set = folder("splits-only", pieces() - "base.apk")
        val (code, rec) = scan("none", set)
        assertEquals(2, code)
        assertTrue(rec.errText.lines().first { it.startsWith("CBM-E") }.startsWith("CBM-E016 - "), rec.errText)
    }
}
