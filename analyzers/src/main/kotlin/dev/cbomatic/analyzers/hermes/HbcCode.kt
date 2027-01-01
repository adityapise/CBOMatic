package dev.cbomatic.analyzers.hermes

import java.util.BitSet

/** Why the instructions of a function could not be taken as they are. */
public enum class HbcCodeError {
    UNKNOWN_OPCODE,

    /** An instruction reaches past the end of the body. */
    INSTRUCTION_PAST_END,

    /** The last instruction goes on to the next one, and there is none. */
    RUNS_OFF_END,

    /** A jump, a switch or an exception handler names a byte that is not the start of an instruction of this body. */
    BAD_TARGET,

    /** A switch table or an exception table that is not where it may be, or larger than the file allows. */
    BAD_TABLE,
    BAD_STRING,
    BAD_FUNCTION,
    BAD_BIGINT,

    /** The switch and exception tables of the file together have more entries than the file allows. */
    TABLE_LIMIT,

    /** The body names a register that the frame of the function does not have. */
    BAD_REGISTER,
}

/** One case of a switch: [string] indexes [HbcFile.strings], or is -1 in a switch on integers. */
public data class HbcSwitchCase(val string: Int, val target: Int)

/** One instruction. [offset] and the targets count in bytes from the start of the body. */
public class HbcInstruction internal constructor(
    private val bytes: ByteArray,
    private val start: Int,
    public val offset: Int,
    public val opcode: HbcOpcode,
    /** The cases of a switch, in table order; empty for every other instruction. The default target is an operand. */
    public val cases: List<HbcSwitchCase>,
) {
    /** The number of operand [index] (from 0): signed for the signed types, the raw bits of a double. */
    public fun operand(index: Int): Long {
        var at = start + 1
        for (i in 0 until index) at += opcode.operands[i].type.size
        return number(bytes, at, opcode.operands[index].type)
    }

    /** Where operand [index], a jump distance, leads. */
    public fun target(index: Int): Int = (offset + operand(index)).toInt()
}

/** An exception handler: [start] until [end] (exclusive) go to [target], in bytes from the start of the body. */
public data class HbcHandler(val start: Int, val end: Int, val target: Int)

public fun interface HbcVisitor {
    /** [function] is the first one that uses the body and could be analysed. */
    public fun visit(function: HbcFunction, instruction: HbcInstruction)
}

/** What [HbcCode.read] could not read. */
public class HbcDisassembly(
    /**
     * For each function, by index, why it could not be analysed, or null: it was checked and its body was visited. A
     * function of size 0 has no body to visit and no error: the compiler makes one where it finds that nothing can run.
     */
    public val errors: List<HbcCodeError?>,
    /** Bytes of the distinct bodies of which every function could be analysed. */
    public val analysedBytes: Long,
    /**
     * For each function, by index, its checked exception handlers in table order, which is the order Hermes searches
     * them in. Empty for a function with an error. Decoded when asked for.
     */
    public val handlers: List<List<HbcHandler>>,
)

/** The [size] entries of an exception table at byte [at] of the file. */
private class Handlers(private val bytes: ByteArray, private val at: Int, override val size: Int) :
    AbstractList<HbcHandler>() {
    override fun get(index: Int): HbcHandler {
        if (index < 0 || index >= size) throw IndexOutOfBoundsException("handler $index of $size")
        fun field(i: Int) = number(bytes, at + 4 + 12 * index + 4 * i, HbcOperandType.UINT32).toInt()
        return HbcHandler(field(0), field(1), field(2))
    }
}

/** The [size] entries of a switch table at byte [at] of the file, whose targets count from byte [start] of the body. */
private class SwitchCases(
    private val bytes: ByteArray,
    private val at: Int,
    override val size: Int,
    private val strings: Boolean,
    private val start: Int,
) : AbstractList<HbcSwitchCase>() {
    override fun get(index: Int): HbcSwitchCase {
        if (index < 0 || index >= size) throw IndexOutOfBoundsException("case $index of $size")
        var from = at + (if (strings) 8 else 4) * index
        var string = -1
        if (strings) {
            string = number(bytes, from, HbcOperandType.UINT32).toInt()
            from += 4
        }
        return HbcSwitchCase(string, (start + number(bytes, from, HbcOperandType.ADDR32)).toInt())
    }
}

private fun number(bytes: ByteArray, at: Int, type: HbcOperandType): Long {
    var value = 0L
    for (i in 0 until type.size) value = value or ((bytes[at + i].toLong() and 0xff) shl (8 * i))
    if (!type.signed) return value
    val shift = 64 - 8 * type.size
    return value shl shift shr shift
}

/**
 * Disassembles the functions of a [HbcFile]. A body is checked as a whole before its first instruction is visited:
 * opcodes, lengths, the end, every jump and switch target, string, function and BigInt indexes. The exception table of
 * each function is checked against its body. A function that fails is reported and the others go on.
 *
 * The bytes come from strangers. Several functions may use one body: it is read and visited once. One pass over the
 * functions in the order of their bodies needs no table of what was seen: memory is a byte per function, a bit per
 * byte of one body, and the functions of one body. All switch and exception table entries together are at most the
 * file size / 4, which real files stay far below: each entry there has at least 4 bytes of its own. A table is
 * charged only when it lies where it may.
 */
public object HbcCode {
    public fun read(file: HbcFile, visitor: HbcVisitor): HbcDisassembly = Walk(file, visitor).read()

    private const val HAS_HANDLERS = 0x08
    private val NEVER_GOES_ON =
        setOf("Ret", "Throw", "Jmp", "JmpLong", "Unreachable", "SwitchImm", "UIntSwitchImm", "StringSwitchImm")

    /**
     * Calls that may be the last instruction in 98 and 99: the compiler writes nothing behind a call of a function that
     * it knows to always throw. 96 always writes a `Ret` there.
     */
    private val CALLS =
        setOf("Call", "Call1", "Call2", "Call3", "Call4", "Construct", "CallWithNewTarget", "CallWithNewTargetLong")

    /**
     * The number of `HermesBuiltin.throwTypeError`: 44 in 98 and 99, 42 in 96 (`Builtins.def` of facebook/hermes). A
     * call of it does not come back, and the compiler of 98 and 99 ends every generator and async function body with
     * one. No body of 96 was seen to end with a call of a builtin, so the rule is for 98 and 99 only.
     */
    private const val THROW_TYPE_ERROR = 44

    private class Bad(val error: HbcCodeError) : Exception(error.name, null, false, false)

    private fun fail(error: HbcCodeError): Nothing = throw Bad(error)

    private class Walk(private val file: HbcFile, private val visitor: HbcVisitor) {
        private val bytes = file.bytes
        private val opcodes = HbcOpcodes.of(file.version)
        private val debug = file.sections.getValue(HbcSection.DEBUG_INFO).offset.toLong()
        private val bigints = file.sections.getValue(HbcSection.BIGINT_TABLE).size / 8
        private var budget = ((bytes.size - file.trailingBytes) / 4).toLong()

        /** Of each function: 0, or the ordinal of its error + 1. */
        private val errors = ByteArray(file.functions.size)

        /** A bit for each byte of the current body at which an instruction starts. */
        private val starts = BitSet()

        /** The highest register the current body names, or -1. */
        private var highest = -1L

        fun read(): HbcDisassembly {
            // Body offset in the high half, function index in the low half.
            val order = LongArray(errors.size) { (file.functions[it].offset.toLong() shl 32) or it.toLong() }
            order.sort()
            var analysed = 0L
            var from = 0
            while (from < order.size) {
                var to = from + 1
                while (to < order.size && order[to] ushr 32 == order[from] ushr 32) to++
                analysed += body(order, from, to)
                from = to
            }
            val found = errors
            val list = object : AbstractList<HbcCodeError?>() {
                override val size: Int get() = found.size

                override fun get(index: Int): HbcCodeError? =
                    if (found[index].toInt() == 0) null else HbcCodeError.entries[found[index] - 1]
            }
            val handlers = object : AbstractList<List<HbcHandler>>() {
                override val size: Int get() = found.size

                override fun get(index: Int): List<HbcHandler> {
                    if (found[index].toInt() != 0) return emptyList()
                    val function = file.functions[index]
                    // Nothing has checked the table of an empty function.
                    if (function.size == 0 || function.flags and HAS_HANDLERS == 0) return emptyList()
                    val count = number(bytes, function.infoOffset, HbcOperandType.UINT32)
                    return Handlers(bytes, function.infoOffset, count.toInt())
                }
            }
            return HbcDisassembly(list, analysed, handlers)
        }

        private fun set(index: Int, error: HbcCodeError) {
            errors[index] = (error.ordinal + 1).toByte()
        }

        /**
         * The functions `order[from until to]`, whose bodies start at the same byte. [HbcFile] refuses bodies that partly
         * share bytes, so all of them that are not empty are the same body. Returns its size if all could be analysed.
         */
        private fun body(order: LongArray, from: Int, to: Int): Long {
            var shared: HbcFunction? = null
            for (i in from until to) {
                val function = file.functions[order[i].toInt()]
                if (function.size != 0 && shared == null) shared = function
            }
            val body = shared ?: return 0
            starts.clear()
            val error = attempt { check(body) }
            // Exception tables belong to the function, not the body. Table offset in the high half, index in the low.
            val tables = ArrayList<Long>(0)
            var all = true
            var first = -1
            for (i in from until to) {
                val function = file.functions[order[i].toInt()]
                if (function.size == 0) continue
                val found = error ?: HbcCodeError.BAD_REGISTER.takeIf { function.registers <= highest }
                if (found != null) {
                    set(function.index, found)
                    all = false
                } else if (function.flags and HAS_HANDLERS != 0) {
                    tables += (function.infoOffset.toLong() shl 32) or function.index.toLong()
                } else if (first < 0) {
                    first = function.index
                }
            }
            tables.sort()
            var verdict: HbcCodeError? = null
            for (i in tables.indices) {
                val function = file.functions[tables[i].toInt()]
                if (i == 0 || tables[i] shr 32 != tables[i - 1] shr 32) verdict = attempt { handlers(function) }
                val found = verdict
                if (found != null) {
                    set(function.index, found)
                    all = false
                } else if (first < 0 || function.index < first) {
                    first = function.index
                }
            }
            if (first >= 0) visit(file.functions[first])
            return if (all) body.size.toLong() else 0
        }

        private inline fun attempt(check: () -> Unit): HbcCodeError? = try {
            check()
            null
        } catch (bad: Bad) {
            bad.error
        }

        /** First every instruction by itself, which gives the starts; then what names another place. */
        private fun check(function: HbcFunction) {
            var at = 0
            var last: HbcOpcode? = null
            highest = -1
            while (at < function.size) {
                val opcode = opcodes.getOrNull(bytes[function.offset + at].toInt() and 0xff)
                    ?: fail(HbcCodeError.UNKNOWN_OPCODE)
                if (opcode.length > function.size - at) fail(HbcCodeError.INSTRUCTION_PAST_END)
                var operandAt = function.offset + at + 1
                for (operand in opcode.operands) {
                    if (operand.kind != HbcOperandKind.VALUE) {
                        val index = number(bytes, operandAt, operand.type)
                        when (operand.kind) {
                            HbcOperandKind.STRING -> if (index >= file.strings.size) fail(HbcCodeError.BAD_STRING)
                            HbcOperandKind.FUNCTION -> if (index >= file.functions.size) fail(HbcCodeError.BAD_FUNCTION)
                            else -> if (index >= bigints) fail(HbcCodeError.BAD_BIGINT)
                        }
                    }
                    if (operand.type == HbcOperandType.REG8 || operand.type == HbcOperandType.REG32) {
                        highest = maxOf(highest, number(bytes, operandAt, operand.type))
                    }
                    operandAt += operand.type.size
                }
                starts.set(at)
                last = opcode
                at += opcode.length
            }
            if (last == null || !neverGoesOn(last, function.offset + at - last.length)) fail(HbcCodeError.RUNS_OFF_END)

            var start = starts.nextSetBit(0)
            while (start >= 0) {
                val opcode = opcodes[bytes[function.offset + start].toInt() and 0xff]
                var operandAt = function.offset + start + 1
                for (operand in opcode.operands) {
                    val type = operand.type
                    if (type == HbcOperandType.ADDR8 || type == HbcOperandType.ADDR32) {
                        target(start + number(bytes, operandAt, type), function)
                    }
                    operandAt += type.size
                }
                table(function, start, opcode)
                start = starts.nextSetBit(start + 1)
            }
        }

        private fun neverGoesOn(opcode: HbcOpcode, at: Int): Boolean = opcode.name in NEVER_GOES_ON ||
            file.version != 96 &&
            (opcode.name in CALLS || opcode.name.startsWith("CallBuiltin") && bytes[at + 2].toInt() == THROW_TYPE_ERROR)

        private fun target(target: Long, function: HbcFunction) {
            if (target < 0 || target >= function.size || !starts.get(target.toInt())) fail(HbcCodeError.BAD_TARGET)
        }

        /**
         * Checks the table of the switch at [start]: it lies behind the body, aligned to 4 in the file; it is within what
         * the file allows; every string exists and every target, counted from the instruction, is an instruction.
         */
        private fun table(function: HbcFunction, start: Int, opcode: HbcOpcode) {
            val strings = opcode.name == "StringSwitchImm"
            if (!strings && opcode.name != "SwitchImm" && opcode.name != "UIntSwitchImm") return
            val instruction = HbcInstruction(bytes, function.offset + start, start, opcode, emptyList())
            val count = count(instruction, strings)
            // An integer switch has at least one case: the minimum is not above the maximum.
            if (!strings && count < 1) fail(HbcCodeError.BAD_TABLE)
            val entry = if (strings) 8 else 4
            val at = at(function, instruction, strings)
            if (at < function.offset.toLong() + function.size || at + count * entry > debug) fail(HbcCodeError.BAD_TABLE)
            take(count)
            for (i in 0 until count.toInt()) {
                var from = at.toInt() + entry * i
                if (strings) {
                    if (number(bytes, from, HbcOperandType.UINT32) >= file.strings.size) fail(HbcCodeError.BAD_STRING)
                    from += 4
                }
                target(start + number(bytes, from, HbcOperandType.ADDR32), function)
            }
        }

        private fun count(switch: HbcInstruction, strings: Boolean): Long =
            if (strings) switch.operand(4) else switch.operand(4) - switch.operand(3) + 1

        private fun at(function: HbcFunction, switch: HbcInstruction, strings: Boolean): Long =
            (function.offset.toLong() + switch.offset + switch.operand(if (strings) 2 else 1) + 3) and 3L.inv()

        private fun take(entries: Long) {
            if (entries > budget) fail(HbcCodeError.TABLE_LIMIT)
            budget -= entries
        }

        /** The cases of an instruction of a body that has passed [check]. */
        private fun cases(function: HbcFunction, instruction: HbcInstruction): List<HbcSwitchCase> {
            val name = instruction.opcode.name
            val strings = name == "StringSwitchImm"
            if (!strings && name != "SwitchImm" && name != "UIntSwitchImm") return emptyList()
            val at = at(function, instruction, strings).toInt()
            return SwitchCases(bytes, at, count(instruction, strings).toInt(), strings, instruction.offset)
        }

        /** The exception table: a count, then start, end (exclusive) and target of each handler, from the body start. */
        private fun handlers(function: HbcFunction) {
            val at = function.infoOffset.toLong()
            if (at < function.offset.toLong() + function.size || at % 4 != 0L || at > debug - 4) {
                fail(HbcCodeError.BAD_TABLE)
            }
            val count = number(bytes, at.toInt(), HbcOperandType.UINT32)
            if (at + 4 + 12 * count > debug) fail(HbcCodeError.BAD_TABLE)
            take(count)
            for (i in 0 until count.toInt()) {
                val from = at.toInt() + 4 + 12 * i
                val first = number(bytes, from, HbcOperandType.UINT32)
                val end = number(bytes, from + 4, HbcOperandType.UINT32)
                target(first, function)
                if (end != function.size.toLong()) target(end, function)
                if (first > end) fail(HbcCodeError.BAD_TARGET)
                target(number(bytes, from + 8, HbcOperandType.UINT32), function)
            }
        }

        /** The body has passed [check]. */
        private fun visit(function: HbcFunction) {
            var start = starts.nextSetBit(0)
            while (start >= 0) {
                val opcode = opcodes[bytes[function.offset + start].toInt() and 0xff]
                val at = function.offset + start
                val cases = cases(function, HbcInstruction(bytes, at, start, opcode, emptyList()))
                visitor.visit(function, HbcInstruction(bytes, at, start, opcode, cases))
                start = starts.nextSetBit(start + 1)
            }
        }
    }
}
