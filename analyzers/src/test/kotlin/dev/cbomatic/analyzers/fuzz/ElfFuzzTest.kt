package dev.cbomatic.analyzers.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.cbomatic.analyzers.native.ElfMalformedException
import dev.cbomatic.analyzers.native.ElfReader
import dev.cbomatic.analyzers.native.ElfStrings
import kotlin.test.assertTrue

/** §10 #13 ELF reader: an image whose ranges lie inside the file, or [ElfMalformedException]. */
class ElfFuzzTest {
    @FuzzTest
    fun read(data: ByteArray) {
        val image = try {
            ElfReader.read(data)
        } catch (_: ElfMalformedException) {
            return
        }
        assertTrue(image.readOnlyRanges.all { it.start in 0 until it.end && it.end <= data.size }, "ranges inside the file")
        assertTrue(image.readOnlyRanges.zipWithNext().all { (a, b) -> a.end < b.start }, "ranges sorted and apart")
        ElfStrings.scan(data, image, Long.MAX_VALUE) { at, text -> assertTrue(at >= 0 && at + text.length <= data.size) }
    }
}
