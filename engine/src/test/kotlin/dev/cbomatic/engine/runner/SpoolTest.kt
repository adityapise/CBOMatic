package dev.cbomatic.engine.runner

import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.WorkUnit
import java.nio.file.Files
import java.nio.file.Path
import org.junit.jupiter.api.io.TempDir
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class SpoolTest {
    @TempDir
    lateinit var dir: Path

    private fun record(key: String) = SpoolRecord(
        analyzerId = "dex",
        analyzerVersion = 1,
        unitKey = key,
        status = UnitStatus.OK,
        result = AnalyzerResult(emptyList(), listOf(CoverageSignal("S", key, null, emptyList())), emptyList()),
    )

    @Test
    fun `units and records round-trip with A_5 file names and no part files left`() {
        val w = SpoolWriter(dir, 1L shl 30)
        val units = listOf(WorkUnit("dex", "classes.dex", listOf(EntryRef("", "classes.dex", 10, 5, 8, 1)), weightBytes = 10))
        w.writeUnits(units)
        w.writeResult(record("classes.dex"))
        w.writeResult(record("classes2.dex"))
        val names = Files.list(dir).use { s -> s.map { it.fileName.toString() }.sorted().toList() }
        assertEquals(3, names.size, names.toString())
        assertTrue(names.all { !it.endsWith(".part") })
        assertTrue(Regex("^000001-dex-[0-9a-f]{12}\\.json$").matches(names[0]), names[0])
        val r = SpoolReader(dir)
        assertEquals(units, r.units())
        val keys = mutableListOf<String>()
        r.forEachRecord { keys += it.unitKey; true }
        assertEquals(listOf("classes.dex", "classes2.dex"), keys)
    }

    @Test
    fun `a torn last record is ignored and earlier records are used`() {
        val w = SpoolWriter(dir, 1L shl 30)
        w.writeResult(record("classes.dex"))
        w.writeResult(record("classes2.dex"))
        val full = Files.readString(dir.resolve(Files.list(dir).use { s -> s.map { it.fileName.toString() }.sorted().toList() }.last()))
        Files.writeString(dir.resolve("000003-dex-abcdefabcdef.json"), full.substring(0, full.length / 2))
        Files.writeString(dir.resolve("000004-dex-000000000000.json.part"), full)
        val r = SpoolReader(dir)
        val keys = mutableListOf<String>()
        r.forEachRecord { keys += it.unitKey; true }
        assertEquals(listOf("classes.dex", "classes2.dex"), keys)
        assertEquals(1, r.skippedFiles)
    }

    @Test
    fun `missing units file and missing spool folder are handled`() {
        assertNull(SpoolReader(dir).units())
        val none = SpoolReader(dir.resolve("absent"))
        var count = 0
        none.forEachRecord { count++; true }
        assertEquals(0, count)
    }

    @Test
    fun `the reader stops when the consumer says so`() {
        val w = SpoolWriter(dir, 1L shl 30)
        repeat(5) { w.writeResult(record("c$it.dex")) }
        var count = 0
        SpoolReader(dir).forEachRecord { count++; count < 2 }
        assertEquals(2, count)
    }

    @Test
    fun `the size cap is reported once reached`() {
        val w = SpoolWriter(dir, 100)
        assertFalse(w.capReached)
        w.writeResult(record("classes.dex"))
        assertTrue(w.capReached)
    }

    @Test
    fun `lock errors are retried and then counted`() {
        var calls = 0
        assertTrue(FileRetry.attempt { if (++calls < 3) throw java.nio.file.AccessDeniedException("x") })
        assertEquals(3, calls)
        calls = 0
        assertFalse(FileRetry.attempt { calls++; throw java.nio.file.NoSuchFileException("x") })
        assertEquals(6, calls)
    }
}
