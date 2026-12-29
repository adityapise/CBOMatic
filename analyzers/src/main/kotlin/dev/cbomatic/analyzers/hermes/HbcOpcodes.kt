package dev.cbomatic.analyzers.hermes

/** How one operand is stored; [signed] ones are read as two's complement. A [DOUBLE] is its 8 bytes of IEEE 754. */
public enum class HbcOperandType(internal val typeName: String, public val size: Int, public val signed: Boolean = false) {
    REG8("Reg8", 1),
    REG32("Reg32", 4),
    UINT8("UInt8", 1),
    UINT16("UInt16", 2),
    UINT32("UInt32", 4),

    /** A jump target, counted from the first byte of the instruction. */
    ADDR8("Addr8", 1, signed = true),
    ADDR32("Addr32", 4, signed = true),
    IMM32("Imm32", 4, signed = true),
    DOUBLE("Double", 8),
}

/** What the number of an operand is an index of. */
public enum class HbcOperandKind { VALUE, STRING, FUNCTION, BIGINT }

public data class HbcOperand(val type: HbcOperandType, val kind: HbcOperandKind)

public class HbcOpcode internal constructor(
    public val number: Int,
    public val name: String,
    public val operands: List<HbcOperand>,
) {
    /** In bytes, the opcode byte included. */
    public val length: Int = 1 + operands.sumOf { it.type.size }
}

/**
 * The opcodes of bytecode 96, 98 and 99, from the resource that `:tools:generateHermesOpcodes` writes from the
 * `BytecodeList.def` files of facebook/hermes (MIT).
 */
public object HbcOpcodes {
    private val tables: Map<Int, List<HbcOpcode>> by lazy { load() }

    /** The opcodes of bytecode [version], at the index that is their number. */
    public fun of(version: Int): List<HbcOpcode> = tables[version] ?: throw HbcException(HbcError.UNSUPPORTED_VERSION)

    private fun load(): Map<Int, List<HbcOpcode>> {
        val text = checkNotNull(HbcOpcodes::class.java.getResource("/cbomatic/hermes/opcodes.txt")).readText()
        val types = HbcOperandType.entries.associateBy { it.typeName }
        val result = LinkedHashMap<Int, MutableList<HbcOpcode>>()
        var table = mutableListOf<HbcOpcode>()
        for (line in text.lineSequence().map { it.trim() }) {
            if (line.isEmpty() || line.startsWith("#")) continue
            val words = line.split(' ')
            if (words[0] == "version") {
                table = mutableListOf()
                result[words[1].toInt()] = table
                continue
            }
            check(words[0].toInt() == table.size) { "opcodes.txt is out of order: $line" }
            val operands = words.drop(2).map { word ->
                val kind = word.substringAfter(':', "value").uppercase()
                HbcOperand(types.getValue(word.substringBefore(':')), HbcOperandKind.valueOf(kind))
            }
            table += HbcOpcode(table.size, words[1], operands)
        }
        return result
    }
}
