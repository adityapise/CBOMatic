package dev.cbomatic.engine.ingest

import dev.cbomatic.engine.ingest.IngestTestSupport.open
import dev.cbomatic.engine.ingest.IngestTestSupport.rejected
import dev.cbomatic.engine.ingest.IngestTestSupport.write
import dev.cbomatic.fixtures.ZipBuilder
import java.nio.file.Path
import java.util.Random
import java.util.concurrent.atomic.AtomicLong
import org.apache.commons.compress.archivers.zip.ZipFile
import org.junit.jupiter.api.io.TempDir
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class ZipReaderTest {
    @TempDir
    lateinit var dir: Path

    private fun generated(seed: Long): ZipBuilder {
        val r = Random(seed)
        val z = ZipBuilder.minimalApk()
        repeat(5 + r.nextInt(20)) { i ->
            val size = when (r.nextInt(4)) {
                0 -> 0
                1 -> r.nextInt(100)
                2 -> r.nextInt(200_000)
                else -> 1 + r.nextInt(5_000)
            }
            val data = if (r.nextBoolean()) ByteArray(size).also { r.nextBytes(it) } else ByteArray(size) { (it % 7).toByte() }
            val name = "assets/d${r.nextInt(5)}/f$i-ü${if (r.nextBoolean()) ".bin" else ".txt"}"
            z.add(name, data, if (r.nextBoolean()) ZipBuilder.DEFLATED else ZipBuilder.STORED) { dataDescriptor = r.nextInt(4) == 0 }
        }
        if (seed % 3 == 0L) z.comment = "release build $seed".toByteArray()
        return z
    }

    @Test
    fun `same entries and bytes as commons-compress on 10 generated zips`() {
        for (seed in 1L..10L) {
            val path = write(dir, generated(seed), "g$seed.apk")
            val ours = open(path).use { o -> o.archive.entries.associate { it.name to o.archive.bytes(it, Long.MAX_VALUE) } }
            val theirs = ZipFile.builder().setPath(path).get().use { zf ->
                zf.entries.toList().associate { e -> e.name to zf.getInputStream(e).use { it.readAllBytes() } }
            }
            assertEquals(theirs.keys, ours.keys, "seed $seed")
            theirs.forEach { (n, b) -> assertContentEquals(b, ours[n], "seed $seed $n") }
        }
    }

    @Test
    fun `ZIP64 EOCD and ZIP64 extra fields are read`() {
        val z = ZipBuilder.minimalApk().add("assets/big.bin", ByteArray(70_000) { it.toByte() }) { zip64 = true }
        z.zip64Eocd = true
        open(write(dir, z)).use { o ->
            val e = o.archive["assets/big.bin"]!!
            assertEquals(70_000, e.uncompressedSize)
            assertContentEquals(ByteArray(70_000) { it.toByte() }, o.archive.bytes(e, 1 shl 20))
        }
    }

    /** Data offset + size overflowed a Long, and a negative offset passed the bounds check (found by ZipFuzzTest). */
    @Test
    fun `a ZIP64 compressed size of 2^63 - 1 and a negative ZIP64 offset are out of bounds`() {
        val zip = ZipBuilder().add("a", ByteArray(20)) { zip64 = true; dataDescriptor = true }.build()
        val cases = mapOf(
            "ZIP-DATA-BOUNDS" to ZipBuilder.patchZip64(zip, ZipBuilder.ZIP64_CSIZE, Long.MAX_VALUE),
            "ZIP-LOCAL-OFFSET" to ZipBuilder.patchZip64(zip, ZipBuilder.ZIP64_OFFSET, -256),
        )
        for ((detail, bytes) in cases) {
            ZipArchive.open(ArraySource(bytes), IngestTestSupport.limits(), AtomicLong(), "").use { z ->
                assertEquals(listOf(detail), z.problems.map { it.detail })
                assertEquals(emptyList(), z.entries)
            }
        }
    }

    @Test
    fun `an archive comment is fine, a fake EOCD inside it is rejected like Android does`() {
        open(write(dir, ZipBuilder.minimalApk().apply { comment = "signed by CI".toByteArray() })).close()
        val fake = byteArrayOf(0x50, 0x4b, 0x05, 0x06) + ByteArray(18)
        rejected(write(dir, ZipBuilder.minimalApk().apply { comment = fake + "x".toByteArray() }, "f.apk"), "CBM-E005", "ZIP-TRAILING-BYTES")
    }

    @Test
    fun `CRC mismatch after inflation and a wrong data descriptor are entry errors`() {
        val z = ZipBuilder.minimalApk()
            .add("assets/a.bin", ByteArray(1000) { 1 }) { cdCrc = 1234; localCrc = 1234 }
            .add("assets/b.bin", ByteArray(1000) { 2 }) { dataDescriptor = true; descriptorCrc = 99 }
        open(write(dir, z)).use { o ->
            val a = assertFailsWith<ZipEntryCorruptException> { o.archive.bytes(o.archive["assets/a.bin"]!!, 1 shl 20) }
            assertEquals("ZIP-CRC-MISMATCH", a.code)
            val b = assertFailsWith<ZipEntryCorruptException> { o.archive.open(o.archive["assets/b.bin"]!!) }
            assertEquals("ZIP-DD-MISMATCH", b.code)
        }
    }

    @Test
    fun `the view lists entries sorted, reads them bounded and refuses unknown names`() {
        open(write(dir, ZipBuilder.minimalApk().add("assets/z.bin", ByteArray(10)).add("assets/a.bin", ByteArray(3_000)))).use { o ->
            val v = ZipArtifactView(o.archive, o.result.kind!!, "app.apk", "00", o.result.skippedEntries)
            assertEquals(listOf("AndroidManifest.xml", "assets/a.bin", "assets/z.bin", "classes.dex", "resources.arsc"), v.entries().map { it.path })
            val a = v.entries().first { it.path == "assets/a.bin" }
            assertEquals(3_000, v.bytes(a, 3_000).size)
            assertEquals("LIMIT-BYTES", assertFailsWith<ZipLimitException> { v.bytes(a, 2_999) }.code)
            assertFailsWith<IllegalArgumentException> { v.open(a.copy(container = "x")) }
        }
    }
}
