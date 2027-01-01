package dev.cbomatic.analyzers.manifest

import dev.cbomatic.analyzers.manifest.ManifestTestSupport.run
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.InputKind
import dev.cbomatic.fixtures.android.AppSpec
import dev.cbomatic.fixtures.android.AxmlBuilder
import dev.cbomatic.fixtures.android.FakeContext
import dev.cbomatic.fixtures.android.MapArtifactView
import java.time.Duration
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import org.junit.jupiter.api.Assertions.assertTimeoutPreemptively

/** C22, C23: a settings file must not buy long time or much memory with few bytes. */
class ResourceBombTest {
    /** The diagnostic of the sound app with [entry] replaced by [bytes], and the time it took in milliseconds. */
    private fun refused(entry: String, bytes: ByteArray, code: String, status: DiagnosticStatus): Long {
        val files = MapArtifactView.unzip(AxmlBuilder.apk(AppSpec()).zip.build()) + (entry to bytes)
        val view = MapArtifactView(InputKind.APK, mapOf("" to files))
        val before = System.nanoTime()
        val d = run(view).result.diagnostics.single()
        val millis = (System.nanoTime() - before) / 1_000_000
        assertEquals(Triple(code, status, listOf(entry)), Triple(d.code, d.status, d.affectedFiles))
        return millis
    }

    private fun equalStrings(bytes: ByteArray) {
        val millis = refused("AndroidManifest.xml", bytes, "LIMIT-POOL-STRINGS", DiagnosticStatus.BUDGET_EXCEEDED)
        assertTrue(millis < 1000, "took $millis ms")
    }

    @Test
    fun `20 000 equal stored strings`() = equalStrings(ResourceBombs.xml(ResourceBombs.storedPool(20_000)))

    @Test
    fun `20 000 offsets of -1`() = equalStrings(ResourceBombs.xml(ResourceBombs.absentPool(20_000)))

    @Test
    fun `20 000 different invalid UTF-8 strings of the same text`() = equalStrings(ResourceBombs.xml(ResourceBombs.invalidUtf8Pool(20_000)))

    @Test
    fun `equal strings spread over many pools count together`() =
        equalStrings(ResourceBombs.xml(*Array(10) { ResourceBombs.storedPool(1_000) }))

    @Test
    fun `4 000 nested elements are malformed before ARSCLib reads them`() {
        refused("AndroidManifest.xml", ResourceBombs.nestedElements(4_000), "MANIFEST-MALFORMED", DiagnosticStatus.FAILED)
    }

    private fun check(b: ByteArray) = ResChunkCheck.check(b, FakeContext.DEFAULT_LIMITS, "x")

    @Test
    fun `1 400 equal strings are read, a few more are not`() {
        check(ResourceBombs.xml(ResourceBombs.storedPool(1_414)))
        assertFailsWith<ParseLimitException> { check(ResourceBombs.xml(ResourceBombs.storedPool(1_416))) }
    }

    @Test
    fun `256 open elements are read, 257 are not`() {
        check(ResourceBombs.nestedElements(256))
        assertFailsWith<MalformedResourceException> { check(ResourceBombs.nestedElements(257)) }
    }

    @Test
    fun `elements of an XML file inside an element count on top of it`() {
        val inner = ResourceBombs.xml(*Array(100) { ResourceBombs.start() })
        check(ResourceBombs.xml(*Array(150) { ResourceBombs.start() }, inner))
        assertFailsWith<MalformedResourceException> { check(ResourceBombs.xml(*Array(200) { ResourceBombs.start() }, inner)) }
    }

    /** ARSCLib reads an XML file inside an element on its own: an end tag in it closes nothing outside. */
    @Test
    fun `end tags inside an inner XML file or before any element do not lower the count`() {
        val pairs = Array(600) { if (it % 2 == 0) ResourceBombs.start() else ResourceBombs.xml(ResourceBombs.end()) }
        assertFailsWith<MalformedResourceException> { check(ResourceBombs.xml(*pairs)) }
        assertFailsWith<MalformedResourceException> {
            check(ResourceBombs.xml(*Array(300) { ResourceBombs.end() }, *Array(257) { ResourceBombs.start() }))
        }
    }

    /** Elements that are closed again do not add up. */
    @Test
    fun `many elements one after another are read`() {
        check(ResourceBombs.xml(*Array(2_000) { if (it % 2 == 0) ResourceBombs.start() else ResourceBombs.end() }))
    }

    @Test
    fun `1 100 000 empty slots are read`() {
        ResChunkCheck.checkTable(ResourceBombs.table(17, 65_000, empty = true), FakeContext.DEFAULT_LIMITS, "x")
    }

    @Test
    fun `a second value pool inside the table is malformed`() {
        assertTimeoutPreemptively(Duration.ofSeconds(20)) {
            refused("resources.arsc", ResourceBombs.twoPools(), "MANIFEST-MALFORMED", DiagnosticStatus.FAILED)
        }
    }

    /** The sound app with [table] as its resource table: read, without a diagnostic, in under a second. */
    private fun readQuickly(table: ByteArray) {
        val files = MapArtifactView.unzip(AxmlBuilder.apk(AppSpec(nsc = emptyList())).zip.build()) + ("resources.arsc" to table)
        assertTimeoutPreemptively(Duration.ofSeconds(20)) {
            val before = System.nanoTime()
            val r = run(MapArtifactView(InputKind.APK, mapOf("" to files)))
            val millis = (System.nanoTime() - before) / 1_000_000
            assertEquals(emptyList(), r.result.diagnostics)
            assertTrue(millis < 1000, "took $millis ms")
        }
    }

    /** ARSCLib ignores the size of the table chunk, so nothing behind it may reach it. */
    @Test
    fun `a second pool behind the table is not read`() = readQuickly(ResourceBombs.twoPools(behind = true))

    @Test
    fun `spare bytes at the end of the table do not lead ARSCLib out of it`() = readQuickly(ResourceBombs.loopBehindTable())

    @Test
    fun `equal strings behind spare bytes are not read`() = readQuickly(ResourceBombs.stringsBehindTable(20_000))

    @Test
    fun `sparse type chunks count up to their highest index`() {
        ResChunkCheck.checkTable(ResourceBombs.sparseTable(40), FakeContext.DEFAULT_LIMITS, "x")
        val e = assertFailsWith<ParseLimitException> {
            ResChunkCheck.checkTable(ResourceBombs.sparseTable(50), FakeContext.DEFAULT_LIMITS, "x")
        }
        assertEquals("LIMIT-TABLE-ENTRIES", e.code)
    }

    @Test
    fun `one high index and many small chunks of the same type are over the entry limit`() {
        ResChunkCheck.checkTable(ResourceBombs.sparseTable(400, oneHigh = true), FakeContext.DEFAULT_LIMITS, "x")
        val e = assertFailsWith<ParseLimitException> {
            ResChunkCheck.checkTable(ResourceBombs.sparseTable(5_000, oneHigh = true), FakeContext.DEFAULT_LIMITS, "x")
        }
        assertEquals("LIMIT-TABLE-ENTRIES", e.code)
    }

    @Test
    fun `1 100 000 offsets that share one entry are over the entry limit`() {
        refused("resources.arsc", ResourceBombs.table(17, 65_000), "LIMIT-TABLE-ENTRIES", DiagnosticStatus.BUDGET_EXCEEDED)
    }
}
