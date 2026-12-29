package dev.cbomatic.analyzers.hermes

import dev.cbomatic.analyzers.hermes.HbcImage.Fn
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Instructions and switch tables of one version, written by hand for [HbcImage]. */
internal class HbcAssembler(val version: Int) {
    private val byName = HbcOpcodes.of(version).associateBy { it.name }

    val dense = if (version == 96) "SwitchImm" else "UIntSwitchImm"

    fun ins(name: String, vararg operands: Long): ByteArray {
        val opcode = byName.getValue(name)
        require(operands.size == opcode.operands.size) { "$name takes ${opcode.operands.size}" }
        val out = ByteBuffer.allocate(opcode.length).order(ByteOrder.LITTLE_ENDIAN).put(opcode.number.toByte())
        opcode.operands.forEachIndexed { i, operand ->
            for (b in 0 until operand.type.size) out.put((operands[i] shr (8 * b)).toByte())
        }
        return out.array()
    }

    fun ints(vararg values: Int): ByteArray =
        ByteBuffer.allocate(4 * values.size).order(ByteOrder.LITTLE_ENDIAN).also { b -> values.forEach { b.putInt(it) } }.array()

    /**
     * A switch on [min]..[max] as the first instruction, then `Ret` (the default) and `Ret`. [entries] count from the
     * switch: 18 and 20 are the two `Ret`. [table] is where the switch says its table is.
     */
    fun switch(vararg entries: Int, min: Long = 0, max: Long = min + entries.size - 1, table: Int = 22, default: Long = 18): Fn {
        val code = ins(dense, 0, table.toLong(), default, min, max) + ins("Ret", 0) + ins("Ret", 0)
        return Fn(code = code, tables = ints(*entries))
    }

    /** A string switch (98 and 99) of (string, target) cases as the first instruction; 18 and 20 are `Ret`. */
    fun stringSwitch(vararg cases: Pair<Int, Int>, size: Long = cases.size.toLong(), table: Int = 22): Fn {
        val code = ins("StringSwitchImm", 0, 0, table.toLong(), 18, size) + ins("Ret", 0) + ins("Ret", 0)
        return Fn(code = code, tables = ints(*cases.flatMap { listOf(it.first, it.second) }.toIntArray()))
    }

    fun image(vararg functions: Fn): HbcImage = HbcImage(version).also { it.functions = functions.toList() }
}
