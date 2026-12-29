package dev.cbomatic.analyzers.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.cbomatic.analyzers.hermes.HbcDataflow
import dev.cbomatic.analyzers.hermes.HbcException
import dev.cbomatic.analyzers.hermes.HbcFact
import dev.cbomatic.analyzers.hermes.HbcFile
import dev.cbomatic.analyzers.hermes.HbcFunctionFacts
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Hermes dataflow: facts or a reason for each function that can be read, once; the same facts when run again; no more
 * steps than allowed; and [HbcException] for a file that cannot be read.
 */
class HbcDataflowFuzzTest {
    @FuzzTest
    fun read(data: ByteArray) {
        val file = try {
            HbcFile.read(data)
        } catch (_: HbcException) {
            return
        }
        fun run(): Pair<List<HbcFunctionFacts>, Set<Int>> {
            val found = mutableListOf<HbcFunctionFacts>()
            val checked = HbcDataflow(file, functionSteps = FUNCTION, fileSteps = FILE).read { found += it }
            return found to file.functions.indices.filter { checked.errors[it] == null }.toSet()
        }
        val (found, readable) = run()
        val seen = found.flatMap { it.functions }
        assertEquals(readable, seen.toSet())
        assertEquals(readable.size, seen.size, "each function once")
        // The step that goes over a limit is counted: it can be a literal or the registers of a frame.
        for (one in found) if (one.error == null) assertTrue(one.steps <= FUNCTION)
        assertTrue(found.filter { it.error == null }.sumOf { it.steps } <= FILE)
        for (one in found) {
            assertTrue(one.error == null || one.facts.isEmpty())
            val size = file.functions[one.functions.first()].size
            assertTrue(one.facts.all { it.offset in 0 until size })
            assertEquals(one.facts.sortedBy { it.offset }, one.facts)
            for (call in one.facts.filterIsInstance<HbcFact.Call>()) assertTrue(call.objects.size <= FUNCTION)
        }
        assertEquals(found.map { it.facts to it.steps }, run().first.map { it.facts to it.steps })
    }

    private companion object {
        const val FUNCTION = 20_000L
        const val FILE = 100_000L
    }
}
