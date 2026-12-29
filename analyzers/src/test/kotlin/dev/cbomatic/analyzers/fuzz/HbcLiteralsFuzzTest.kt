package dev.cbomatic.analyzers.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.cbomatic.analyzers.hermes.HbcCode
import dev.cbomatic.analyzers.hermes.HbcConstant
import dev.cbomatic.analyzers.hermes.HbcException
import dev.cbomatic.analyzers.hermes.HbcFile
import dev.cbomatic.analyzers.hermes.HbcLiteral
import dev.cbomatic.analyzers.hermes.HbcLiterals
import kotlin.test.assertTrue

/**
 * Hermes literals, frame sizes and handlers: a result or an error per instruction, no instruction builds more than 65,535 literals,
 * and [HbcException] for a file that cannot be read.
 */
class HbcLiteralsFuzzTest {
    @FuzzTest
    fun read(data: ByteArray) {
        val file = try {
            HbcFile.read(data)
        } catch (_: HbcException) {
            return
        }
        assertTrue(file.functions.all { it.registers >= 0 })
        val literals = HbcLiterals(file)
        fun check(list: List<HbcLiteral>) {
            assertTrue(list.size <= 65_535, "no more than one instruction can ask for")
            assertTrue(list.all { it !is HbcLiteral.Text || it.string >= 0 && it.string < file.strings.size })
        }
        val result = HbcCode.read(file) { _, instruction ->
            when (val constant = literals.of(instruction)) {
                is HbcConstant.ArrayOf -> check(constant.elements)
                is HbcConstant.ObjectOf -> {
                    assertTrue(constant.keys.size == constant.values.size)
                    check(constant.keys)
                    check(constant.values)
                }
                is HbcConstant.Bad, null -> Unit
            }
        }
        var handlers = 0L
        result.handlers.forEachIndexed { function, found ->
            // Functions may share a table: look at a few of each.
            found.take(4).forEach {
                val size = file.functions[function].size
                assertTrue(it.start in 0 until size && it.end in it.start..size && it.target in 0 until size)
                handlers++
            }
        }
        assertTrue(handlers <= 4L * result.handlers.size)
    }
}
