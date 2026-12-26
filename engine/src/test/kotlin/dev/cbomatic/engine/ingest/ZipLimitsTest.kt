package dev.cbomatic.engine.ingest

import dev.cbomatic.engine.ingest.IngestTestSupport.limits
import dev.cbomatic.engine.ingest.IngestTestSupport.open
import dev.cbomatic.engine.ingest.IngestTestSupport.write
import dev.cbomatic.fixtures.ZipBuilder
import java.nio.file.Path
import java.util.Random
import org.junit.jupiter.api.io.TempDir
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class ZipLimitsTest {
    @TempDir
    lateinit var dir: Path

    private fun random(n: Int) = ByteArray(n).also { Random(n.toLong()).nextBytes(it) }

    private fun drain(o: Ingest.Opened, name: String) = o.archive.open(o.archive[name]!!).use { s -> s.readAllBytes() }

    @Test
    fun `a 1000-to-1 bomb stops on the ratio limit, counting inflated bytes`() {
        val z = ZipBuilder.minimalApk().add("assets/bomb.bin", ByteArray(64 shl 20))
        open(write(dir, z)).use { o ->
            val csize = o.archive["assets/bomb.bin"]!!.compressedSize
            assertTrue(csize * 200 < (64 shl 20), "fixture ratio")
            val e = assertFailsWith<ZipLimitException> { drain(o, "assets/bomb.bin") }
            assertEquals("LIMIT-RATIO", e.code)
            val limitBytes = maxOf(1L shl 20, 200 * csize)
            assertTrue(o.archive.totalInflated <= limitBytes + (64 shl 10), "inflated ${o.archive.totalInflated} > $limitBytes")
        }
    }

    @Test
    fun `entries under 1 MB are exempt from the ratio`() {
        open(write(dir, ZipBuilder.minimalApk().add("assets/zeros.bin", ByteArray(1 shl 20)))).use { o ->
            assertEquals(1 shl 20, drain(o, "assets/zeros.bin").size)
        }
    }

    @Test
    fun `total inflated bytes stop at --max-inflated`() {
        val z = ZipBuilder.minimalApk()
        repeat(3) { z.add("assets/r$it.bin", random(1 shl 20)) }
        // 2 MiB of assets plus the few manifest bytes read for type detection fit; the third entry does not.
        open(write(dir, z), limits("max-inflated" to "2100k")).use { o ->
            drain(o, "assets/r0.bin")
            drain(o, "assets/r1.bin")
            assertEquals("LIMIT-INFLATED", assertFailsWith<ZipLimitException> { drain(o, "assets/r2.bin") }.code)
            assertTrue(o.archive.totalInflated <= 2_100L * 1024 + (64 shl 10))
        }
    }

    @Test
    fun `per-entry and per-DEX limits`() {
        val z = ZipBuilder.minimalApk().add("assets/big.bin", random(2 shl 20), ZipBuilder.STORED).add("classes2.dex", random(3 shl 20))
        open(write(dir, z), limits("max-entry" to "1m")).use { o ->
            assertEquals("LIMIT-ENTRY", assertFailsWith<ZipLimitException> { drain(o, "assets/big.bin") }.code)
        }
        open(write(dir, z, "b.apk"), limits("max-dex" to "2m")).use { o ->
            assertEquals("LIMIT-DEX", assertFailsWith<ZipLimitException> { drain(o, "classes2.dex") }.code)
            assertEquals(2 shl 20, drain(o, "assets/big.bin").size)
        }
    }

    @Test
    fun `too many entries is found from the EOCD count before any entry is parsed`() {
        val z = ZipBuilder.minimalApk().apply { repeat(8) { add("assets/$it", byteArrayOf(1)) } }
        open(write(dir, z), limits("max-entries" to "10")).use { o ->
            assertTrue(o.result.entryLimitHit)
            assertEquals(0, o.archive.entries.size)
            assertEquals(listOf("LIMIT-HIT:LIMIT-ENTRIES"), o.result.signals.map { "${it.code}:${it.detail}" })
        }
        val claims = ZipBuilder.minimalApk().apply {
            zip64Eocd = true
            eocdEntryCount = 300_001
        }
        open(write(dir, claims, "c.apk")).use { o ->
            assertTrue(o.result.entryLimitHit, "300 001 claimed entries with a 3-record central directory")
            assertEquals(0, o.archive.entries.size)
        }
    }
}
