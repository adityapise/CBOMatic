package dev.cbomatic.engine.ingest

import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.Limits
import dev.cbomatic.engine.ingest.IngestTestSupport.write
import dev.cbomatic.fixtures.PbBuilder
import dev.cbomatic.fixtures.ZipBuilder
import dev.cbomatic.fixtures.ZipBuilder.Companion.DEFLATED
import dev.cbomatic.fixtures.ZipBuilder.Companion.STORED
import java.nio.file.Path
import org.junit.jupiter.api.io.TempDir
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** C10: ART does not check the CRC of a DEX it loads (measured on API 24 and 37, stored and deflated). */
class WrongCrcDexTest {
    @TempDir
    lateinit var dir: Path

    private var n = 0
    private val code = ByteArray(4096) { (it % 7).toByte() }

    private fun apk(configure: ZipBuilder.() -> Unit): Path =
        write(dir, ZipBuilder().add("AndroidManifest.xml", ZipBuilder.AXML).apply(configure).build(), "w${n++}.apk")

    private fun ZipBuilder.wrong(name: String, method: Int) = add(name, code, method) {
        cdCrc = 7
        localCrc = 7
    }

    private fun open(p: Path, limits: Limits = IngestTestSupport.limits()) = IngestTestSupport.open(p, limits)

    private fun details(o: Ingest.Opened) = o.result.signals.map { it.detail.orEmpty() }

    private fun scanned(entry: String) = "ZIP-CRC-MISMATCH: $entry has a wrong checksum; Android runs it anyway, so it is treated as code"

    private fun read(o: Ingest.Opened, name: String) = o.archive.bytes(o.archive[name]!!, 1L shl 20)

    @Test
    fun `a chain DEX with a wrong checksum is read and reported, stored or deflated`() {
        for (method in listOf(STORED, DEFLATED)) {
            open(apk { wrong("classes.dex", method) }).use { o ->
                assertEquals(listOf(scanned("classes.dex")), details(o))
                assertEquals(CoverageLevel.REDUCED, o.result.signals.single().affects)
                assertEquals(listOf("classes.dex"), o.result.signals.single().entries)
                assertFalse(o.result.anomalousInput)
                assertTrue(o.archive.totalInflated < code.size, "the check does not use up the inflation limit")
                assertContentEquals(code, read(o, "classes.dex"))
            }
        }
    }

    @Test
    fun `the second DEX of the chain is covered too`() {
        open(apk { add("classes.dex", code); wrong("classes2.dex", STORED) }).use { o ->
            assertEquals(listOf(scanned("classes2.dex")), details(o))
            assertContentEquals(code, read(o, "classes2.dex"))
        }
    }

    @Test
    fun `any other entry with a wrong checksum is corrupt as before`() {
        val p = apk { add("classes.dex", code); wrong("classes3.dex", STORED); wrong("assets/classes.dex", STORED); wrong("assets/a.bin", DEFLATED) }
        open(p).use { o ->
            assertEquals(emptyList(), details(o))
            for (name in listOf("classes3.dex", "assets/classes.dex", "assets/a.bin")) {
                assertEquals("ZIP-CRC-MISMATCH", assertFailsWith<ZipEntryCorruptException> { read(o, name) }.code)
            }
        }
    }

    @Test
    fun `a chain DEX with a wrong size or descriptor stays corrupt`() {
        val size = apk { add("classes.dex", code, DEFLATED) { cdUncompressedSize = 5000; localUncompressedSize = 5000 } }
        val descriptor = apk { add("classes.dex", code, STORED) { dataDescriptor = true; descriptorCrc = 7 } }
        for (p in listOf(size, descriptor)) {
            open(p).use { o ->
                assertEquals(emptyList(), details(o))
                assertFailsWith<ZipEntryCorruptException> { read(o, "classes.dex") }
            }
        }
    }

    @Test
    fun `a DEX over a limit is not reported as scanned`() {
        for (limits in listOf(IngestTestSupport.limits().copy(maxDexBytes = 100), IngestTestSupport.limits().copy(maxInflatedBytes = 100))) {
            open(apk { wrong("classes.dex", DEFLATED) }, limits).use { o ->
                assertEquals(emptyList(), details(o))
                assertFailsWith<ZipLimitException> { read(o, "classes.dex") }
            }
        }
    }

    @Test
    fun `the checks of all splits share one inflation limit`() {
        val split = ZipBuilder().add("AndroidManifest.xml", ZipBuilder.AXML).apply { wrong("classes.dex", DEFLATED) }.build()
        val names = listOf("splits/base-a.apk", "splits/base-b.apk")
        val apks = ZipBuilder().add("toc.pb", PbBuilder.toc(names)).apply { names.forEach { add(it, split, STORED) } }.build()
        val p = write(dir, apks, "two.apks")
        open(p).use { o -> assertEquals(names.map { scanned("$it!/classes.dex") }, details(o)) }
        open(p, IngestTestSupport.limits().copy(maxInflatedBytes = code.size * 3L / 2)).use { o ->
            assertEquals(listOf(scanned("${names[0]}!/classes.dex")), details(o).filter { "ZIP-CRC-MISMATCH" in it })
        }
    }
}
