package dev.cbomatic.analyzers.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.cbomatic.analyzers.hermes.HbcCallRules
import dev.cbomatic.analyzers.hermes.HbcCandidates
import dev.cbomatic.analyzers.hermes.HbcDataflow
import dev.cbomatic.analyzers.hermes.HbcException
import dev.cbomatic.analyzers.hermes.HbcFact
import dev.cbomatic.analyzers.hermes.HbcFile
import dev.cbomatic.analyzers.hermes.HbcLibraries
import dev.cbomatic.analyzers.hermes.HbcLibraryFile
import dev.cbomatic.analyzers.hermes.HbcModules
import dev.cbomatic.analyzers.hermes.HbcOrigin
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Metro module graph: an answer for every value of every call, with modules of the table only; twice the same. Also the rules on top of it (H07). */
class HbcModulesFuzzTest {
    @FuzzTest(maxDuration = "10m")
    fun read(data: ByteArray) {
        val file = try {
            HbcFile.read(data)
        } catch (_: HbcException) {
            return
        }
        fun dataflow() = HbcDataflow(file, functionSteps = 20_000, fileSteps = 100_000)
        fun run(): List<Any?> {
            val modules = HbcModules.read(file, dataflow(), steps = 200_000)
            val table = modules.modules.toSet()
            val told = mutableListOf<Any?>(modules.error, modules.modules, modules.counts)
            assertTrue((modules.error == null) == (modules.counts != null))
            for (id in table) assertTrue(modules.strings(id).all { it in file.strings.indices })
            dataflow().read { facts ->
                // A body can have a million functions.
                for (function in facts.functions.take(4)) {
                    modules.owner(function)?.let { assertTrue(it in table) }
                    for (call in facts.facts.filterIsInstance<HbcFact.Call>().take(100)) {
                        for (value in call.arguments.orEmpty().take(4) + call.callee) {
                            val origin = modules.origin(function, value, used = value === call.callee)
                            if (origin is HbcOrigin.Known) {
                                assertTrue(origin.values.size in 1..16)
                                assertTrue(origin.values.all { it.module in table && it.names.size <= 16 })
                            }
                            told += origin
                        }
                    }
                }
            }
            told.add(rules(file, modules, dataflow()))
            return told
        }
        assertEquals(run(), run())
    }

    /** The findings if the first modules were files of the three libraries: other files than the real ones reach the rules too. */
    private fun rules(file: HbcFile, modules: HbcModules, dataflow: HbcDataflow): List<Any> {
        val ids = modules.modules.take(6)
        fun path(id: Int) = "${LIBRARIES[id % LIBRARIES.size]}/$id.js"
        val known = ids.mapNotNull { id ->
            val requires = modules.dependencies(id)?.takeIf { ids.containsAll(it) } ?: return@mapNotNull null
            HbcLibraryFile(path(id), emptyList(), false, requires.map(::path), mapOf(file.version to (modules.codePrint(id) ?: return@mapNotNull null)))
        }
        val candidates = HbcCandidates(HbcCallRules.WANTED, limit = 200)
        dataflow.read { candidates.see(it) }
        assertTrue(candidates.found.size <= 200)
        return HbcCallRules(file, HbcLibraries(file, modules, known), "bundle").run(candidates.found)
    }

    private companion object {
        val LIBRARIES = listOf("crypto-js", "node-forge", "jsencrypt")
    }
}
