package dev.cbomatic.engine.ingest

import dev.cbomatic.engine.ingest.IngestTestSupport.open
import dev.cbomatic.engine.ingest.IngestTestSupport.rejected
import dev.cbomatic.engine.ingest.IngestTestSupport.write
import dev.cbomatic.fixtures.ZipBuilder
import java.nio.file.Path
import org.junit.jupiter.api.io.TempDir
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class InstallabilityTest {
    @TempDir
    lateinit var dir: Path

    private var n = 0

    private fun apk(configure: ZipBuilder.() -> Unit): Path = write(dir, ZipBuilder.minimalApk().apply(configure), "a${n++}.apk")

    /** Rejected without the flag; with --force-anomalous it scans with the signal, the flag and CBM-W008. */
    private fun notInstallable(detail: String, configure: ZipBuilder.() -> Unit) {
        val p = apk(configure)
        rejected(p, "CBM-E005", detail)
        open(p, force = true).use { o ->
            assertTrue(o.result.anomalousInput, detail)
            assertTrue(o.result.warnings.single().startsWith("CBM-W008"))
            assertTrue(o.result.signals.any { it.code == "ANOMALOUS-INPUT" && it.detail == detail }, o.result.signals.toString())
        }
    }

    private fun signalOnly(detail: String, configure: ZipBuilder.() -> Unit) {
        open(apk(configure)).use { o ->
            assertFalse(o.result.anomalousInput)
            assertTrue(o.result.signals.any { it.code == "ANOMALOUS-INPUT" && it.detail == detail && it.affects!!.name == "REDUCED" }, o.result.signals.toString())
        }
    }

    @Test
    fun `duplicate name is CBM-E005`() = notInstallable("ZIP-DUPLICATE") { add("classes.dex", ByteArray(10)) }

    @Test
    fun `local name differing from the central directory is CBM-E005`() =
        notInstallable("ZIP-NAME-MISMATCH") { add("assets/a.txt", ByteArray(3)) { localName = "assets/b.txt".toByteArray() } }

    @Test
    fun `method 99 on a needed entry is CBM-E005, on another entry only a signal`() {
        notInstallable("ZIP-UNKNOWN-METHOD") { add("classes2.dex", ByteArray(10), 99) }
        signalOnly("ZIP-UNKNOWN-METHOD") { add("assets/x.bin", ByteArray(10), 99) }
        open(apk { add("assets/x.bin", ByteArray(10), 12) }).use { o -> assertTrue("assets/x.bin" in o.result.skippedEntries) }
    }

    @Test
    fun `encrypted needed entry is CBM-E004 even when forced, other entries are a signal`() {
        val p = apk { add("classes2.dex", ByteArray(10)) { flags = ZipBuilder.UTF8_FLAG or ZipBuilder.ENCRYPTED_FLAG } }
        rejected(p, "CBM-E004", "ZIP-ENCRYPTED-ENTRY")
        rejected(p, "CBM-E004", "ZIP-ENCRYPTED-ENTRY", force = true)
        signalOnly("ZIP-ENCRYPTED-ENTRY") { add("assets/x.bin", ByteArray(10)) { flags = ZipBuilder.UTF8_FLAG or ZipBuilder.ENCRYPTED_FLAG } }
    }

    @Test
    fun `preamble bytes and bytes after the EOCD comment are CBM-E005`() {
        notInstallable("ZIP-PREAMBLE") { preamble = "MZ-stub".toByteArray() }
        notInstallable("ZIP-TRAILING-BYTES") { trailing = byteArrayOf(0) }
    }

    @Test
    fun `local CRC or size differing from the central directory is CBM-E005`() {
        notInstallable("ZIP-LOCAL-MISMATCH") { add("assets/a.bin", ByteArray(10)) { localCrc = 7 } }
        notInstallable("ZIP-LOCAL-MISMATCH") { add("assets/b.bin", ByteArray(10), ZipBuilder.STORED) { localUncompressedSize = 9 } }
    }

    @Test
    fun `invalid UTF-8 and NUL in a name are CBM-E005`() {
        notInstallable("ZIP-NAME-ENCODING") { addRawName(byteArrayOf(0x61, 0xC3.toByte(), 0x28), ByteArray(1)) }
        notInstallable("ZIP-NAME-ENCODING") { addRawName("a\u0000b".toByteArray(), ByteArray(1)) }
    }

    @Test
    fun `zero entries and a central directory past the EOCD are CBM-E005 even when forced`() {
        rejected(write(dir, ZipBuilder().build(), "e.apk"), "CBM-E005", "ZIP-EMPTY", force = true)
        rejected(apk { eocdCdSize = 1_000_000 }, "CBM-E005", "ZIP-CD-BOUNDS", force = true)
        // ZIP64: offset + size would overflow a Long.
        rejected(apk { zip64Eocd = true; eocdCdSize = Long.MAX_VALUE }, "CBM-E005", "ZIP-CD-BOUNDS", force = true)
    }

    @Test
    fun `stricter-than-Android anomalies are coverage signals`() {
        signalOnly("ZIP-CD-GAP") { cdGap = ByteArray(16) }
        signalOnly("ZIP-NAME-DOTDOT") { add("assets/../../evil.so", ByteArray(1)) }
        signalOnly("ZIP-NAME-ABSOLUTE") { add("/etc/passwd", ByteArray(1)) }
        signalOnly("ZIP-NAME-BACKSLASH") { add("assets\\win.bin", ByteArray(1)) }
        signalOnly("ZIP-OVERLAP") {
            add("assets/outer.bin", ByteArray(0), ZipBuilder.STORED) { containsNext = true }
            add("assets/inner.bin", "inner".toByteArray(), ZipBuilder.STORED)
        }
        signalOnly("ZIP-DD-FLAG-MISMATCH") {
            add("assets/dd.bin", ByteArray(5)) { flags = ZipBuilder.UTF8_FLAG or ZipBuilder.DD_FLAG; localFlags = ZipBuilder.UTF8_FLAG }
        }
    }

    @Test
    fun `the zip-slip name is never used as a path`() {
        open(apk { add("../../outside.txt", "x".toByteArray()) }).use { o ->
            val v = ZipArtifactView(o.archive, o.result.kind!!, "a.apk", "00", o.result.skippedEntries)
            assertEquals("x", String(v.bytes(v.entries().first { it.path == "../../outside.txt" }, 10)))
            assertFalse(dir.resolve("../../outside.txt").normalize().toFile().exists())
        }
    }
}
