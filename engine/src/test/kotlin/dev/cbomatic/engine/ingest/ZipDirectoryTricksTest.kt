package dev.cbomatic.engine.ingest

import dev.cbomatic.engine.ingest.IngestTestSupport.open
import dev.cbomatic.engine.ingest.IngestTestSupport.rejected
import dev.cbomatic.engine.ingest.IngestTestSupport.write
import dev.cbomatic.fixtures.ZipBuilder
import dev.cbomatic.fixtures.ZipBuilder.Companion.STORED
import java.nio.file.Path
import org.junit.jupiter.api.io.TempDir
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/**
 * C09: APKs whose zip directory shows different entries to different readers. What Android does was read in
 * libziparchive `34d05374` and measured on API 24 and 37 emulators; `shown` and `other` stand for two DEX files.
 */
class ZipDirectoryTricksTest {
    private companion object {
        const val COUNT = "ZIP-CD-COUNT: other zip readers may see entries that were not scanned"
        const val CONFLICT = "ZIP-ZIP64-CONFLICT: another Android version may run other code than was scanned"
    }

    @TempDir
    lateinit var dir: Path

    private var n = 0
    private val manifest = "AndroidManifest.xml" to ZipBuilder.AXML
    private val shown = listOf(manifest, "classes.dex" to "shown".toByteArray())
    private val other = listOf(manifest, "classes.dex" to "other".toByteArray())

    private fun file(bytes: ByteArray) = write(dir, bytes, "t${n++}.apk")

    /** The `ANOMALOUS-INPUT` details and the content of `classes.dex` of an archive that opens without `--force-anomalous`. */
    private fun read(bytes: ByteArray): Pair<List<String>, String> = open(file(bytes)).use { o ->
        o.result.signals.filter { it.code == "ANOMALOUS-INPUT" }.map { it.detail.orEmpty() } to
            String(o.archive.bytes(o.archive["classes.dex"]!!, 100))
    }

    @Test
    fun `entries beyond the EOCD count are a signal, Java on Android reads them`() {
        val bytes = HiddenClassJars.lowCount(shown, listOf("classes2.dex" to "hidden".toByteArray()))
        assertEquals(listOf(COUNT) to "shown", read(bytes))
    }

    @Test
    fun `a second directory in the gap is a signal`() = assertEquals(listOf("ZIP-CD-GAP") to "shown", read(HiddenClassJars.gap(shown, other)))

    @Test
    fun `an end record followed by a byte is refused, as by Android`() {
        rejected(file(HiddenClassJars.trailing(shown, other)), "CBM-E005", "ZIP-TRAILING-BYTES")
    }

    @Test
    fun `a second end record in the comment is the one Android reads, and so do we`() =
        assertEquals(emptyList<String>() to "other", read(HiddenClassJars.secondEnd(shown, other)))

    @Test
    fun `a ZIP64 record that differs from the classic fields is a signal, older Android keeps those`() =
        assertEquals(listOf(CONFLICT) to "shown", read(HiddenClassJars.zip64(shown, other)))

    @Test
    fun `a full ZIP64 extra field overrides an unsaturated local offset, as in Android`() {
        open(file(HiddenClassJars.entryZip64(shown, other[1]))).use { o ->
            // The DD flag is the crafted second local header's way past Android's CRC comparison.
            assertEquals(listOf("ZIP-DD-FLAG-MISMATCH", CONFLICT), o.result.signals.filter { it.code == "ANOMALOUS-INPUT" }.map { it.detail.orEmpty() }.sorted())
            val dex = o.archive["classes.dex"]!!
            val data = ByteArray(5).also { o.archive.readRaw(dex.dataOffset, it, 0, it.size) }
            assertEquals("other", String(data))
            // ART maps a stored DEX without looking at the CRC; this reader reports the entry instead of skipping it in silence.
            assertFailsWith<ZipEntryCorruptException> { o.archive.bytes(dex, 100) }
        }
    }

    @Test
    fun `a comment of 65535 bytes makes Android look for ZIP64 records`() {
        val bytes = ZipBuilder.minimalApk().apply { comment = ByteArray(65_535) }.build()
        rejected(file(bytes), "CBM-E005", "ZIP-ZIP64-MISSING")
        open(file(bytes), force = true).use { assertEquals(3, it.archive.entries.size) }
    }

    @Test
    fun `a ZIP64 extra field that Android cannot read is CBM-E005`() {
        // 24 bytes are read as a whole; 16 bytes with only one saturated value leave 8 unread, which Android refuses.
        val cd = ZipBuilder().add(manifest.first, manifest.second, STORED).add("classes.dex", ByteArray(8), STORED) { zip64 = true }.build()
        val at = lastRecord(cd)
        val extra = at + 46 + "classes.dex".length
        val short = cd.copyOfRange(0, extra + 20) + cd.copyOfRange(extra + 28, cd.size)
        put(short, at + 20, 8, 4)
        put(short, at + 30, 20, 2)
        put(short, at + 42, le(cd, extra + 20), 4)
        put(short, extra + 2, 16, 2)
        put(short, short.size - 22 + 12, le(cd, cd.size - 22 + 12) - 8, 4)
        rejected(file(short), "CBM-E005", "ZIP-ZIP64-EXTRA")

        // A local header with only one saturated size.
        val one = cd.copyOf()
        put(one, le(cd, extra + 20) + 18, 8, 4)
        rejected(file(one), "CBM-E005", "ZIP-ZIP64-EXTRA")
    }

    @Test
    fun `valid odd zips give no signal`() {
        val text = "shown".toByteArray()
        fun apk(configure: ZipBuilder.() -> Unit) = ZipBuilder().add(manifest.first, manifest.second).apply(configure).build()
        val records64 = apk { add("classes.dex", text) { zip64 = true }; zip64Eocd = true }
        val comment = apk { add("classes.dex", text); comment = ByteArray(65_534) }
        val descriptor = apk { add("classes.dex", text) { dataDescriptor = true } }
        // The layout zipalign writes: zero padding in the local header's extra field, absent from the directory.
        val aligned = aligned(apk { add("classes.dex", text, STORED) })
        // As Go writes it: all three values in the extra field, only the offset saturated, the others equal.
        val offsetOnly = apk { add("classes.dex", text, STORED) { zip64 = true } }
        val at = lastRecord(offsetOnly)
        put(offsetOnly, at + 20, text.size, 4)
        put(offsetOnly, at + 24, text.size, 4)
        for ((i, bytes) in listOf(records64, comment, descriptor, aligned, offsetOnly).withIndex()) {
            assertEquals(emptyList<String>() to "shown", read(bytes), "case $i")
        }
    }

    /** [zip] with four padding bytes in the local header of its last entry, which must end at the directory. */
    private fun aligned(zip: ByteArray): ByteArray {
        val local = le(zip, lastRecord(zip) + 42)
        val data = local + 30 + "classes.dex".length
        val out = zip.copyOfRange(0, data) + ByteArray(4) + zip.copyOfRange(data, zip.size)
        put(out, local + 28, 4, 2)
        put(out, out.size - 22 + 16, le(out, out.size - 22 + 16) + 4, 4)
        return out
    }

    private fun lastRecord(zip: ByteArray): Int = (zip.size - 46 downTo 0).first { le(zip, it) == 0x02014b50 }

    private fun le(b: ByteArray, at: Int): Int = (0 until 4).sumOf { (b[at + it].toInt() and 0xFF) shl (8 * it) }

    private fun put(b: ByteArray, at: Int, v: Int, count: Int) {
        for (i in 0 until count) b[at + i] = (v ushr (8 * i)).toByte()
    }
}
