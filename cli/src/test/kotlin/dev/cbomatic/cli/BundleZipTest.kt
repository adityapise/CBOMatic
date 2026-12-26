package dev.cbomatic.cli

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.file.Files
import java.nio.file.Path
import java.time.LocalDateTime
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir

/** `--bundle` (cut item 9): zip of submission/, fixed entry times and order, byte-identical across runs. */
class BundleZipTest {
    @TempDir
    lateinit var dir: Path

    private fun entries(zip: ByteArray): List<ZipEntry> = ZipInputStream(ByteArrayInputStream(zip)).use { z ->
        generateSequence { z.nextEntry }.toList()
    }

    private fun bytes(submissionDir: Path): ByteArray =
        ByteArrayOutputStream().also(assertNotNull(BundleZip.build(submissionDir))).toByteArray()

    @Test
    fun `entries sorted, STORED, fixed time, no folders - same bytes for the same files`() {
        val sub = Files.createDirectories(dir.resolve("submission"))
        for (name in listOf("sbi-appendix-t.csv", "cbom.cdx.json", "certin-keys.csv")) Files.writeString(sub.resolve(name), "data of $name")
        Files.writeString(sub.resolve("leftover.csv.part"), "x")
        val a = bytes(sub)
        sub.toFile().listFiles()?.forEach { it.setLastModified(it.lastModified() + 86_400_000L) }
        val b = bytes(sub)
        assertContentEquals(a, b)
        val e = entries(a)
        assertEquals(listOf("cbom.cdx.json", "certin-keys.csv", "sbi-appendix-t.csv"), e.map { it.name })
        assertTrue(e.all { it.method == ZipEntry.STORED && it.timeLocal == LocalDateTime.of(1980, 1, 1, 0, 0) })
    }

    @Test
    fun `no submission files - no zip`() {
        assertNull(BundleZip.build(dir.resolve("submission")))
    }

    @Test
    fun `zip name - appId and versionName, fallbacks and unsafe characters`() {
        assertEquals("com.example.pay_4.2.0_cbom.zip", BundleZip.fileName("com.example.pay", "4.2.0", "app.apk"))
        assertEquals("app-release_unknown_cbom.zip", BundleZip.fileName(null, null, "app-release.apk"))
        assertEquals("com.x_1.0_beta_2__cbom.zip", BundleZip.fileName("com.x", "1.0 beta(2)", "a.apk"))
    }

    @Test
    fun `--bundle zip is byte-identical across two --reproducible runs`() {
        val zips = listOf("out1", "out2").map { out ->
            val (code, rec) = CliFx.real(dir, "scan", CliFx.smallApk.toString(), "-o", out, "--bundle", "--reproducible", "--as-of", "2027-04-16", "--temp-dir", "tmp", "-q")
            assertTrue(code in setOf(0, 1, 5), "exit $code: ${rec.errText}")
            val zip = Files.list(dir.resolve(out)).use { s -> s.filter { it.fileName.toString().endsWith("_cbom.zip") }.toList() }.single()
            assertTrue(zip.fileName.toString().startsWith("dev.droidcbom.zoo"), zip.fileName.toString())
            Files.readAllBytes(zip)
        }
        assertContentEquals(zips[0], zips[1])
        val names = entries(zips[0]).map { it.name }
        assertTrue("cbom.cdx.json" in names && "submission.html" in names, names.toString())
    }
}
