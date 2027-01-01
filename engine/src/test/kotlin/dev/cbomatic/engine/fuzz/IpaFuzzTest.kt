package dev.cbomatic.engine.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.cbomatic.engine.ingest.ArraySource
import dev.cbomatic.engine.ingest.IngestException
import dev.cbomatic.engine.ingest.IngestTestSupport
import dev.cbomatic.engine.ingest.IpaIngest
import kotlin.test.assertTrue

/** §10 #13 IPA reading: any bytes give a consistent listing or an [IngestException]. */
class IpaFuzzTest {
    private val limits = IngestTestSupport.limits("max-inflated" to "16m", "max-entry" to "4m", "max-entries" to "1000")

    @FuzzTest(maxDuration = "10m")
    fun open(data: ByteArray) {
        val opened = try {
            IpaIngest.open(ArraySource(data), limits)
        } catch (_: IngestException) {
            return
        }
        opened.use { o ->
            val files = o.containers.flatMap { c -> c.files.onEach { assertTrue(it.startsWith(c.id)) } }
            assertTrue(files.size == files.toSet().size)
            assertTrue(files.none { it in o.hidden })
            assertTrue(o.programs.all { p -> p.name in files })
        }
    }
}
