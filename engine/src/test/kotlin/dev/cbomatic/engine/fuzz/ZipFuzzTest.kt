package dev.cbomatic.engine.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.cbomatic.engine.ingest.ArraySource
import dev.cbomatic.engine.ingest.IngestException
import dev.cbomatic.engine.ingest.IngestTestSupport
import dev.cbomatic.engine.ingest.ZipArchive
import dev.cbomatic.engine.ingest.ZipEntryCorruptException
import dev.cbomatic.engine.ingest.ZipLimitException
import java.util.concurrent.atomic.AtomicLong
import kotlin.test.assertEquals

/** §10 #13 own zip reader: any bytes give an archive or an [IngestException]; every entry reads or fails with its own type. */
class ZipFuzzTest {
    private val limits = IngestTestSupport.limits("max-inflated" to "16m", "max-entry" to "4m", "max-entries" to "1000")

    @FuzzTest
    fun read(data: ByteArray) {
        val zip = try {
            ZipArchive.open(ArraySource(data), limits, AtomicLong(), "")
        } catch (_: IngestException) {
            return
        }
        zip.use { z ->
            for (e in z.entries) {
                try {
                    assertEquals(e.uncompressedSize, z.bytes(e, limits.maxEntryBytes).size.toLong())
                } catch (_: ZipLimitException) {
                    continue
                } catch (_: ZipEntryCorruptException) {
                    continue
                }
            }
        }
    }
}
