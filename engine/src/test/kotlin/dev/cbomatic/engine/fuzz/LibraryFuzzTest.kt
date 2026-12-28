package dev.cbomatic.engine.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.cbomatic.engine.ingest.ArraySource
import dev.cbomatic.engine.ingest.IngestException
import dev.cbomatic.engine.ingest.IngestTestSupport
import dev.cbomatic.engine.ingest.LibraryIngest
import dev.cbomatic.engine.ingest.ZipEntryCorruptException
import dev.cbomatic.engine.ingest.ZipLimitException
import dev.cbomatic.fixtures.ZipBuilder
import java.nio.file.Files

/**
 * §10 #13 AAR/JAR reading. Each input is read twice: as the library itself, and as the `classes.jar` of a valid AAR,
 * so that mutations reach the nested jar without breaking the outer CRC.
 */
class LibraryFuzzTest {
    private val limits = IngestTestSupport.limits("max-inflated" to "16m", "max-entry" to "4m", "max-entries" to "1000")
    private val spill = Files.createTempDirectory("cbomatic-fuzz").also { it.toFile().deleteOnExit() }

    @FuzzTest
    fun open(data: ByteArray) {
        read(data)
        read(ZipBuilder().add("AndroidManifest.xml", ByteArray(0)).add("classes.jar", data, ZipBuilder.STORED).build())
    }

    private fun read(bytes: ByteArray) {
        try {
            LibraryIngest.open(ArraySource(bytes), limits, IngestTestSupport.objectLimits, spill).close()
        } catch (_: IngestException) {
        } catch (_: ZipLimitException) {
        } catch (_: ZipEntryCorruptException) {
        }
    }
}
