package dev.cbomatic.analyzers.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.cbomatic.analyzers.hermes.HbcCode
import dev.cbomatic.analyzers.hermes.HbcException
import dev.cbomatic.analyzers.hermes.HbcFile
import dev.cbomatic.analyzers.hermes.HbcOperandType
import kotlin.test.assertTrue

/**
 * Hermes disassembler: instructions that lie in their body with targets on instructions, or a reason per function; and
 * [HbcException] for a file that cannot be read.
 */
class HbcCodeFuzzTest {
    @FuzzTest
    fun read(data: ByteArray) {
        val file = try {
            HbcFile.read(data)
        } catch (_: HbcException) {
            return
        }
        file.hashMatches()
        var bytes = 0L
        var cases = 0L
        val starts = HashMap<Int, HashSet<Int>>()
        val targets = ArrayList<Pair<Int, Int>>()
        val result = HbcCode.read(file) { function, instruction ->
            val end = instruction.offset + instruction.opcode.length
            assertTrue(instruction.offset >= 0 && end <= function.size, "instruction inside the body")
            bytes += instruction.opcode.length
            cases += instruction.cases.size
            starts.getOrPut(function.index, ::HashSet) += instruction.offset
            instruction.opcode.operands.forEachIndexed { i, operand ->
                val value = instruction.operand(i)
                if (operand.type == HbcOperandType.ADDR8 || operand.type == HbcOperandType.ADDR32) {
                    targets += function.index to instruction.target(i)
                }
                assertTrue(value >= 0 || operand.type.signed || operand.type == HbcOperandType.DOUBLE)
            }
            instruction.cases.forEach {
                assertTrue(it.string >= -1 && it.string < file.strings.size)
                targets += function.index to it.target
            }
        }
        assertTrue(bytes <= data.size, "each body once")
        assertTrue(cases <= data.size / 4, "switch entries within what the file allows")
        assertTrue(targets.all { it.second in starts.getValue(it.first) }, "targets are instructions")
        assertTrue(result.analysedBytes in 0..bytes)
        assertTrue(result.errors.size == file.functions.size)
    }
}
