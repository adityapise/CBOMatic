package dev.cbomatic.analyzers.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.cbomatic.analyzers.macho.MachoPointer
import dev.cbomatic.analyzers.macho.MachoReader
import dev.cbomatic.analyzers.macho.render
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Mach-O reader: a result for every input, with a reason when it is empty, ranges inside the file and a kept budget. */
class MachoFuzzTest {
    @FuzzTest(maxDuration = "10m")
    fun read(data: ByteArray) {
        val file = MachoReader(BUDGET).read(data)
        assertEquals(file.render(), MachoReader(BUDGET).read(data).render(), "two runs")
        assertTrue(file.steps in 0..BUDGET)
        assertTrue(file.slices.count { it.analysed } == if (file.image == null) 0 else 1)
        val image = file.image
        if (image == null) {
            assertTrue(file.problems.isNotEmpty(), "a reason")
            return
        }
        val slice = file.slices.single { it.analysed }
        assertTrue(slice.offset >= 0 && slice.size >= 0 && slice.offset + slice.size <= data.size, "slice inside the file")
        val mapped = image.segments.filter { it.mapped }
        assertTrue(mapped.all { it.fileOffset >= 0 && it.fileSize >= 0 && it.fileOffset + it.fileSize <= slice.size }, "segments inside the slice")
        assertTrue(image.importsComplete || file.problems.isNotEmpty(), "a reason for missing imports")
        assertTrue(image.slots.zipWithNext().all { (a, b) -> a.address < b.address }, "slots sorted")
        assertTrue(image.slots.all { s -> mapped.any { s.address >= it.address && s.address + 8 <= it.address + it.size } }, "slots in segments")
        for (slot in image.slots.take(SAMPLE)) assertEquals(MachoPointer.Import(slot), image.pointer(slot.address))
        val code = image.code
        assertTrue(code?.complete == true || file.problems.isNotEmpty(), "a reason for missing code")
        code?.stubs?.forEach { assertEquals(12, image.bytes(it.address, 12)?.size, "stub inside the file") }
        code?.uses?.zipWithNext()?.forEach { (a, b) -> assertTrue(a.address < b.address, "each use once") }
        code?.uses?.forEach { use ->
            assertEquals(4, image.bytes(use.address, 4)?.size, "use inside the file")
            assertTrue(image.dataInCode.none { use.address < it.end && it.start < use.address + 4 }, "no use in data")
            assertTrue(use.functionStart.let { it == null || it <= use.address && image.functions.binarySearch(it) >= 0 })
        }
        for (segment in mapped.take(SAMPLE)) for (at in 0L until minOf(segment.size, 64L)) {
            image.pointer(segment.address + at)
            image.cString(segment.address + at, 64)
        }
    }

    private companion object {
        const val BUDGET = 100_000L
        const val SAMPLE = 100
    }
}
