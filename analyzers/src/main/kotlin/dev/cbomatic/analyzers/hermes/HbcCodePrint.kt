package dev.cbomatic.analyzers.hermes

/**
 * Makes a number of the instructions of a body: what they do, with the texts, numbers and literals they name. Left out is
 * what depends on the rest of the file or says nothing: registers, jump distances, places in tables, and the forms of an
 * opcode for near and far or for strict mode. It finds code we know again; it is no protection against forgery.
 */
internal class HbcCodePrint(private val file: HbcFile, private val budget: HbcBudget) {
    private val opcodes = HbcOpcodes.of(file.version)
    private val names = LongArray(opcodes.size) { hash(plain(opcodes[it].name)) }

    /** The operands of each opcode that are numbers of the program itself. */
    private val numbers = Array(opcodes.size) { number ->
        val opcode = opcodes[number]
        val isWanted = WITH_NUMBERS.any { opcode.name.startsWith(it) } || "Environment" in opcode.name
        opcode.operands.indices.filter { i ->
            val operand = opcode.operands[i]
            isWanted && operand.kind == HbcOperandKind.VALUE && operand.type !in REGISTERS
        }.toIntArray()
    }

    /** The number of each string, or 0: made when it is first needed. */
    private val texts = LongArray(file.strings.size)
    private var print = 0L
    private var loose = 0L

    fun add(instruction: HbcInstruction, literal: HbcConstant?) {
        val opcode = instruction.opcode
        see(names[opcode.number])
        opcode.operands.forEachIndexed { i, operand -> if (operand.kind == HbcOperandKind.STRING) see(text(instruction.operand(i).toInt())) }
        val isVariable = "Environment" in opcode.name
        for (i in numbers[opcode.number]) {
            val kept = loose
            see(instruction.operand(i))
            if (isVariable) loose = kept
        }
        for (case in instruction.cases) if (case.string >= 0) see(text(case.string))
        when (literal) {
            is HbcConstant.ArrayOf -> literal.elements.forEach(::see)
            is HbcConstant.ObjectOf -> {
                literal.keys.forEach(::see)
                literal.values.forEach(::see)
            }
            is HbcConstant.Bad, null -> Unit
        }
    }

    fun take(): Long = print.also { print = 0 }

    /** The same without the numbers of captured variables, which depend on what else the module has. */
    fun takeLoose(): Long = loose.also { loose = 0 }

    private fun see(value: Long) {
        print = mix(print * FACTOR + value)
        loose = mix(loose * FACTOR + value)
    }

    private fun see(literal: HbcLiteral) = when (literal) {
        is HbcLiteral.Text -> see(text(literal.string))
        is HbcLiteral.Integer -> see(literal.value.toDouble().toRawBits())
        is HbcLiteral.Real -> see(literal.value.toRawBits())
        is HbcLiteral.Bool -> see(if (literal.value) 1L else 2L)
        HbcLiteral.Null -> see(3L)
        HbcLiteral.Undefined -> see(4L)
        HbcLiteral.PrivateName -> see(5L)
    }

    private fun text(string: Int): Long {
        if (texts[string] != 0L) return texts[string]
        val found = file.strings[string]
        budget.charge(1 + minOf(found.length, MAX_TEXT) / CHARS_PER_STEP)
        // Two long texts of one length are the same here: reading them could take far more time than the file is long.
        val number = if (found.length > MAX_TEXT) found.length.toLong() else hash(found.text())
        return (number or 1L).also { texts[string] = it }
    }

    companion object {
        const val FACTOR = -7046029254386353131L
        private const val MAX_TEXT = 10_000
        private const val CHARS_PER_STEP = 16
        private val REGISTERS = setOf(HbcOperandType.REG8, HbcOperandType.REG32, HbcOperandType.ADDR8, HbcOperandType.ADDR32)
        private val WITH_NUMBERS = listOf("LoadConst", "LoadParam", "GetByIndex", "PutOwnByIndex", "DefineOwnByIndex")
        private val FORMS = listOf("LongIndex", "Long", "Short", "Strict", "Loose")

        fun plain(name: String): String {
            val form = FORMS.firstOrNull { name.endsWith(it) } ?: return if (name.endsWith("EnvironmentL")) name.dropLast(1) else name
            return plain(name.dropLast(form.length))
        }

        fun hash(text: String): Long = text.fold(text.length.toLong()) { hash, c -> mix(hash * FACTOR + c.code) }

        fun mix(value: Long): Long {
            var x = value
            x = (x xor (x ushr 32)) * FACTOR
            x = (x xor (x ushr 29)) * FACTOR
            return x xor (x ushr 32)
        }
    }
}
