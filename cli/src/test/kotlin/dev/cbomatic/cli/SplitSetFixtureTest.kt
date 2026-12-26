package dev.cbomatic.cli

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import kotlin.io.path.name
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.io.TempDir

/**
 * FIX05 acceptance on the prebuilt installed split set `fixtures/bin/demo-bank-installed/` (bundletool `build-apks
 * --mode default` + `extract-apks` of the demo bank AAB, made by regenerate.sh). Skipped while the folder is missing.
 */
class SplitSetFixtureTest {
    @TempDir
    lateinit var dir: Path

    private val installed: Path = ZooFixtures.bin.resolve("demo-bank-installed")

    private fun requireFixture() = assumeTrue(Files.isRegularFile(installed.resolve("base.apk")), "fixtures/bin/demo-bank-installed/ is missing: ${ZooFixtures.REGENERATE}")

    private fun scan(out: String, vararg inputs: Path): Int =
        CliFx.real(dir, "scan", *inputs.map { it.toString() }.toTypedArray(), "-o", out, "--temp-dir", dir.resolve("temp").toString(), "--as-of", "2027-04-16").first

    private fun summary(out: String) = SummaryView.read(dir.resolve(out).resolve("internal/summary.json"))

    private fun components(out: String) =
        Json.parseToJsonElement(Files.readString(dir.resolve(out).resolve("submission/cbom.cdx.json"))).jsonObject
            .getValue("components").jsonArray.map { it.jsonObject }

    private fun componentNames(out: String) = components(out).map { it.getValue("name").jsonPrimitive.content }

    @Test
    fun `base only gives CBM-W004 and MINIMAL`() {
        requireFixture()
        assertEquals(5, scan("base", installed.resolve("base.apk")))
        val s = summary("base")
        assertEquals("MINIMAL", s.level)
        assertTrue("CBM-W004" in s.warnings, s.warnings.toString())
        assertFalse(NATIVE_LIBRARY in componentNames("base"), "the native library is in the split, not in the base APK")
    }

    @Test
    fun `the folder gives no W004, the native library assets and each signing asset once`() {
        requireFixture()
        scan("set", installed)
        val s = summary("set")
        assertFalse("CBM-W004" in s.warnings, s.warnings.toString())
        assertFalse("CBM-W007" in s.warnings, s.warnings.toString())
        // SQLCipher's library sits in split_config.arm64_v8a.apk. It has no rule hit, so it is in the CBOM, not in findings.csv.
        assertTrue(NATIVE_LIBRARY in componentNames("set"), "no native-library component")
        val certs = components("set")
            .filter { it["cryptoProperties"]?.jsonObject?.get("assetType")?.jsonPrimitive?.content == "certificate" }
            .filter { "apk-signer" in it.toString() }
        assertEquals(1, certs.size, "the zoo release certificate once for every piece")
    }

    @Test
    fun `one split removed gives CBM-W007 and REDUCED`() {
        requireFixture()
        val pieces = Files.list(installed).use { s -> s.toList() }.sortedBy { it.name }
        val removed = pieces.first { it.name.startsWith("split_config.") }
        val copy = Files.createDirectories(dir.resolve("in").resolve("partial"))
        pieces.filter { it != removed }.forEach { Files.copy(it, copy.resolve(it.name), StandardCopyOption.REPLACE_EXISTING) }
        scan("partial", copy)
        val s = summary("partial")
        assertEquals("REDUCED", s.level, "${removed.name} removed")
        assertTrue("CBM-W007" in s.warnings)
    }

    private companion object {
        const val NATIVE_LIBRARY = "SQLCipher (libsqlcipher.so)"
    }
}
