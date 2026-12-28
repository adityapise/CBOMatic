package dev.cbomatic.analyzers.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.cbomatic.analyzers.hermes.HbcException
import dev.cbomatic.analyzers.hermes.HbcFile
import kotlin.test.assertTrue

/** Hermes reader: strings and functions that lie inside the file, or [HbcException]. */
class HbcFuzzTest {
    @FuzzTest
    fun read(data: ByteArray) {
        val file = try {
            HbcFile.read(data)
        } catch (_: HbcException) {
            return
        }
        assertTrue(file.sections.values.all { it.offset >= 0 && it.size >= 0 && it.offset.toLong() + it.size <= data.size })
        file.strings.asSequence().take(LIMIT).forEach { assertTrue(it.text().length == it.length) }
        file.functions.asSequence().take(LIMIT).forEach {
            assertTrue(it.offset >= 0 && it.size >= 0 && it.offset.toLong() + it.size <= data.size, "body inside the file")
            assertTrue(it.name in file.strings.indices)
        }
        assertTrue(file.functions.map { it.offset to it.size }.toSet().sumOf { it.second.toLong() } <= data.size)
    }

    private companion object {
        const val LIMIT = 1_000
    }
}
