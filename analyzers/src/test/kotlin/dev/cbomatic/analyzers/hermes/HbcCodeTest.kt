package dev.cbomatic.analyzers.hermes

import dev.cbomatic.analyzers.hermes.HbcCodeError.BAD_BIGINT
import dev.cbomatic.analyzers.hermes.HbcCodeError.BAD_FUNCTION
import dev.cbomatic.analyzers.hermes.HbcCodeError.BAD_REGISTER
import dev.cbomatic.analyzers.hermes.HbcCodeError.BAD_STRING
import dev.cbomatic.analyzers.hermes.HbcCodeError.BAD_TABLE
import dev.cbomatic.analyzers.hermes.HbcCodeError.BAD_TARGET
import dev.cbomatic.analyzers.hermes.HbcCodeError.INSTRUCTION_PAST_END
import dev.cbomatic.analyzers.hermes.HbcCodeError.RUNS_OFF_END
import dev.cbomatic.analyzers.hermes.HbcCodeError.TABLE_LIMIT
import dev.cbomatic.analyzers.hermes.HbcCodeError.UNKNOWN_OPCODE
import dev.cbomatic.analyzers.hermes.HbcImage.Companion.patch
import dev.cbomatic.analyzers.hermes.HbcImage.Fn
import dev.cbomatic.analyzers.material.HermesFiles
import java.security.MessageDigest
import kotlin.io.path.readLines
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotSame
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The disassembler against what `hermesc` itself prints of the real files, and against code made to mislead it. */
class HbcCodeTest {
    private class Read(val file: HbcFile, val result: HbcDisassembly, val code: Map<Int, List<HbcInstruction>>)

    private fun read(bytes: ByteArray): Read {
        val file = HbcFile.read(bytes)
        val code = sortedMapOf<Int, MutableList<HbcInstruction>>()
        val result = HbcCode.read(file) { function, instruction -> code.getOrPut(function.index) { mutableListOf() } += instruction }
        return Read(file, result, code)
    }

    /** The instructions of each function; functions with a shared body have the same. */
    private fun Read.byFunction(): List<List<HbcInstruction>> {
        val bodies = code.entries.associate { file.functions[it.key].offset to it.value }
        return file.functions.map { bodies.getValue(it.offset) }
    }

    /** As `-dump-bytecode -pretty=false` writes them, with the text of a double replaced. */
    private fun digest(functions: List<List<HbcInstruction>>): Pair<Int, String> {
        val hash = MessageDigest.getInstance("SHA-256")
        var count = 0
        for (function in functions) {
            hash.update("F\n".toByteArray())
            for (i in function) {
                val operands = i.opcode.operands.indices.joinToString(", ") { n ->
                    val type = i.opcode.operands[n].type
                    "${if (type == HbcOperandType.DOUBLE) "_" else i.operand(n).toString()}<${type.typeName}>"
                }
                hash.update("${i.offset} ${i.opcode.name}${if (operands.isEmpty()) "" else " $operands"}\n".toByteArray())
                count++
            }
        }
        return count to hash.digest().joinToString("") { "%02x".format(it) }
    }

    @Test
    fun `every instruction, offset and operand is what hermesc prints`() {
        val expected = HermesFiles.root.resolve("instructions.txt").readLines().filterNot { it.startsWith("#") }
            .map { it.split(' ') }.associate { (v, name, count, hash) -> (v.toInt() to name) to (count.toInt() to hash) }
        for (version in HermesFiles.VERSIONS) {
            for (name in HermesFiles.small(version) + "long") {
                val read = read(HermesFiles.binary(version, name))
                assertTrue(read.result.errors.all { it == null }, "$version/$name ${read.result.errors}")
                val bodies = read.file.functions.distinctBy { it.offset }.sumOf { it.size.toLong() }
                assertEquals(bodies, read.result.analysedBytes, "$version/$name")
                assertEquals(expected[version to name], digest(read.byFunction()), "$version/$name")
                assertTrue(read.file.hashMatches(), "$version/$name")
            }
        }
    }

    /** One function of a dump: instruction lines, the index each label stands before, and the two kinds of table. */
    private class Dumped {
        val lines = mutableListOf<String>()
        val labels = mutableMapOf<String, Int>()
        val handlers = mutableListOf<List<String>>()
        val stringCases = mutableListOf<Pair<String, String>>()
    }

    private fun dumped(version: Int, name: String): List<Dumped> {
        val functions = mutableListOf<Dumped>()
        var current: Dumped? = null
        for (line in HermesFiles.root.resolve("dump/$version/$name.txt").readLines(Charsets.ISO_8859_1)) {
            val label = LABEL.matchEntire(line)
            val handler = HANDLER.matchEntire(line)
            val case = CASE.matchEntire(line)
            when {
                FUNCTION.containsMatchIn(line) -> current = Dumped().also { functions += it }
                line.startsWith("Debug filename table") -> current = null
                current == null -> Unit
                line.startsWith("    ") && !line.startsWith("     ") -> current.lines += line.trim()
                label != null -> current.labels[label.groupValues[1]] = current.lines.size
                handler != null -> current.handlers += handler.groupValues.drop(1)
                case != null -> current.stringCases += case.groupValues[1] to case.groupValues[2]
            }
        }
        return functions
    }

    @Test
    fun `names, operands, jump and switch targets equal the dumps`() {
        for (version in HermesFiles.VERSIONS) {
            for (name in HermesFiles.small(version)) {
                val read = read(HermesFiles.binary(version, name))
                val dump = dumped(version, name)
                assertEquals(read.file.functions.size, dump.size, "$version/$name")
                read.byFunction().zip(dump).forEachIndexed { f, (code, dumped) ->
                    val where = "$version/$name function $f"
                    assertEquals(dumped.lines.map { it.substringBefore(' ') }, code.map { it.opcode.name }, where)
                    val at = dumped.labels.mapValues { code[it.value].offset }
                    val used = mutableSetOf<Int>()
                    code.zip(dumped.lines).forEach { (i, line) ->
                        val printed = OPERAND.findAll(line.substringAfter(' ', "")).map { it.value.trim() }.toList()
                        assertEquals(i.opcode.operands.size, printed.size, "$where: $line")
                        i.opcode.operands.forEachIndexed { n, operand ->
                            equalsPrinted(read.file, i, n, operand, printed[n], at, used, "$where: $line")
                        }
                        used += i.cases.map { it.target }
                    }
                    used += dumped.handlers.flatMap { h -> h.map { at.getValue(it) } }
                    val printedHandlers = dumped.handlers.map { (from, to, target) ->
                        HbcHandler(at.getValue(from), at.getValue(to), at.getValue(target))
                    }
                    assertEquals(printedHandlers, read.result.handlers[f], where)
                    // The switches on integers list no table: their targets are the labels that nothing else names.
                    assertEquals(at.values.toSet(), used, where)
                    assertEquals(
                        dumped.stringCases,
                        code.flatMap { it.cases }.filter { it.string >= 0 }.map { case ->
                            read.file.strings[case.string].text() to at.entries.single { it.value == case.target }.key
                        },
                        where,
                    )
                }
            }
        }
    }

    private fun equalsPrinted(
        file: HbcFile,
        instruction: HbcInstruction,
        n: Int,
        operand: HbcOperand,
        printed: String,
        at: Map<String, Int>,
        used: MutableSet<Int>,
        where: String,
    ) {
        val value = instruction.operand(n)
        when {
            operand.type == HbcOperandType.ADDR8 || operand.type == HbcOperandType.ADDR32 -> {
                assertEquals(at.getValue(printed), instruction.target(n), where)
                used += instruction.target(n)
            }
            operand.type == HbcOperandType.REG8 || operand.type == HbcOperandType.REG32 -> assertEquals(printed, "r$value", where)
            operand.type == HbcOperandType.DOUBLE -> assertEquals(printed.toDouble(), Double.fromBits(value), where)
            // The constructor of a class, likewise.
            instruction.opcode.name.startsWith("Create") && instruction.opcode.name.contains("Class") && n == instruction.opcode.operands.lastIndex ->
                assertEquals(printed.toLong(), value, where)
            operand.kind == HbcOperandKind.FUNCTION -> {
                val name = file.strings[file.functions[value.toInt()].name].text()
                assertEquals(printed.substringAfter('<').removeSuffix(">"), name, where)
            }
            // hermesc does not declare this name as a string, and prints its number.
            instruction.opcode.name == "DefineOwnById" && n == 3 -> assertEquals(printed.toLong(), value, where)
            operand.kind == HbcOperandKind.STRING -> {
                val text = file.strings[value.toInt()].text()
                assertTrue(printed.startsWith('"'), "a string operand, printed as $where")
                // The dumper cuts long strings and escapes what is not ASCII.
                val shown = printed.drop(1).substringBeforeLast('"')
                if ('\\' !in shown) assertTrue(if (printed.endsWith("...")) text.startsWith(shown) else text == shown, where)
            }
            // hermesc prints a BigInt instead of its index.
            operand.kind == HbcOperandKind.BIGINT -> Unit
            // The name of a builtin, for its number.
            printed.startsWith("\"HermesBuiltin.") -> assertEquals(HbcOperandKind.VALUE, operand.kind, where)
            else -> assertEquals(printed.toLong(), value, where)
        }
    }

    @Test
    fun `the operands that the lists do not declare are read as what they are`() {
        for (version in listOf(98, 99)) {
            val read = read(HermesFiles.binary(version, "crypto-O0"))
            val names = read.code.values.flatten().filter { it.opcode.name == "DefineOwnById" }
                .onEach { assertEquals(HbcOperandKind.STRING, it.opcode.operands[3].kind) }
                .map { read.file.strings[it.operand(3).toInt()].text() }
            assertTrue(names.containsAll(listOf("ecb", "cbc", "publicKey")), "$version $names")
        }
        assertEquals(HbcOperandKind.FUNCTION, HbcOpcodes.of(96).single { it.name == "CallDirectLongIndex" }.operands[2].kind)
    }

    @Test
    fun `long has the instructions of its extract`() {
        for (version in HermesFiles.VERSIONS) {
            val read = read(HermesFiles.binary(version, "long"))
            val names = read.code.values.flatten().map { it.opcode.name }.toSet()
            val extract = HermesFiles.root.resolve("dump/$version/long.extract.txt").readLines()
            val expected = extract.filter { it.startsWith("    ") && !it.startsWith("     ") }.map { it.trim().substringBefore(' ') }
            assertTrue(expected.isNotEmpty() && names.containsAll(expected), "$version ${expected - names}")
        }
    }

    @Test
    fun `a wrong SHA-1 is told`() {
        for (version in HermesFiles.VERSIONS) {
            val bytes = HermesFiles.binary(version, "flow")
            assertTrue(HbcFile.read(bytes + ByteArray(7)).hashMatches())
            for (at in listOf(bytes.size - 1, bytes.size - 20, 12)) {
                val changed = bytes.copyOf().also { it[at] = (it[at] + 1).toByte() }
                assertFalse(HbcFile.read(changed).hashMatches(), "$version byte $at")
            }
        }
    }

    /** The error of the one function [fn], which also must not be visited when it has one. */
    private fun error(assembler: HbcAssembler, fn: Fn): HbcCodeError? {
        val read = read(assembler.image(fn).build())
        val error = read.result.errors.single()
        assertEquals(error == null, read.code.isNotEmpty(), "visited")
        assertEquals(if (error == null) fn.length.toLong() else 0L, read.result.analysedBytes)
        return error
    }

    private fun each(test: HbcAssembler.() -> Unit) = HermesFiles.VERSIONS.forEach { HbcAssembler(it).test() }

    private fun HbcAssembler.code(vararg instructions: ByteArray): HbcCodeError? =
        error(this, Fn(code = instructions.fold(ByteArray(0), ByteArray::plus)))

    @Test
    fun `unknown opcodes, cut instructions and code that runs off the end`() = each {
        val ret = ins("Ret", 0)
        assertNull(code(ret))
        val opcodes = HbcOpcodes.of(version).size
        for (number in listOf(opcodes, 255)) assertEquals(UNKNOWN_OPCODE, code(byteArrayOf(number.toByte()), ret), "$number")
        assertEquals(INSTRUCTION_PAST_END, code(ret, ins("Call1", 0, 0, 0).copyOf(3)))
        assertEquals(RUNS_OFF_END, code(ins("LoadConstNull", 0)))
        assertEquals(RUNS_OFF_END, code(ret, ins("Mov", 0, 0)))
        // A conditional jump goes on when it is not taken.
        assertEquals(RUNS_OFF_END, code(ret, ins("JmpTrue", -2, 0)))
        for (end in listOf(ret, ins("Throw", 0), ins("Unreachable"), ins("Jmp", -2), ins("JmpLong", -2))) {
            assertNull(code(ret, end))
        }
    }

    @Test
    fun `of the builtins only throwTypeError may end a body of 98 and 99`() = each {
        for (call in listOf("CallBuiltin", "CallBuiltinLong")) {
            assertEquals(if (version == 96) RUNS_OFF_END else null, code(ins(call, 0, 44, 1)), call)
            for (builtin in listOf(0L, 43L, 45L, 255L)) assertEquals(RUNS_OFF_END, code(ins(call, 0, builtin, 1)), "$builtin")
        }
    }

    @Test
    fun `a call may end a body of 98 and 99`() = each {
        // Of a function that always throws. `hermesc` 99 -O -g0 ends `function e(x) { try { fail(x); } catch (z) { fail(z); } }`
        // with `Call2 r0, r1, r0, r2`; 96 always puts a `Ret` behind it.
        val calls = listOf(
            ins("Call", 0, 0, 1), ins("Call1", 0, 0, 0), ins("Call2", 0, 0, 0, 0), ins("Call3", 0, 0, 0, 0, 0),
            ins("Call4", 0, 0, 0, 0, 0, 0), ins("Construct", 0, 0, 1),
        ) + if (version == 96) {
            listOf(ins("CallLong", 0, 0, 1), ins("ConstructLong", 0, 0, 1), ins("CallDirect", 0, 1, 0))
        } else {
            listOf(ins("CallWithNewTarget", 0, 0, 0, 1), ins("CallWithNewTargetLong", 0, 0, 0, 0))
        }
        for (call in calls) assertEquals(if (version == 96) RUNS_OFF_END else null, code(call), "opcode ${call[0]}")
        // The function that is called here is `require`, which comes back.
        if (version != 96) assertEquals(RUNS_OFF_END, code(ins("CallRequire", 0, 0, 1)))
    }

    @Test
    fun `jumps must lead to an instruction of the same body`() = each {
        val ret = ins("Ret", 0)
        assertNull(code(ins("JmpTrue", 3, 0), ret))
        // Into the middle of an instruction, before the body, at its end and far past it.
        for (distance in listOf(1L, 2L, 4L, -1L, -128L, 5L, 127L)) {
            assertEquals(BAD_TARGET, code(ins("JmpTrue", distance, 0), ret), "$distance")
        }
        for (distance in listOf(Int.MIN_VALUE.toLong(), Int.MAX_VALUE.toLong(), 7L, -1L)) {
            assertEquals(BAD_TARGET, code(ins("JmpLong", distance), ret), "long $distance")
        }
        // Into the body of another function: the hiding place.
        val jumping = Fn(code = ins("JmpLong", 8))
        val read = read(image(jumping, Fn(code = ins("Ret", 0), at = 8)).build())
        assertEquals(listOf(BAD_TARGET, null), read.result.errors.toList())
        assertEquals(setOf(1), read.code.keys)
        assertEquals(2, read.result.analysedBytes)
    }

    @Test
    fun `switch tables are read behind the body and their targets checked`() = each {
        val read = read(image(switch(18, 20, min = 5)).build())
        assertNull(read.result.errors.single())
        assertEquals(listOf(HbcSwitchCase(-1, 18), HbcSwitchCase(-1, 20)), read.code.getValue(0).first().cases)
        for (entry in listOf(1, 19, 22, -2, Int.MIN_VALUE, Int.MAX_VALUE)) {
            assertEquals(BAD_TARGET, error(this, switch(18, entry)), "entry $entry")
        }
        assertEquals(BAD_TARGET, error(this, switch(18, default = 19)))
        // In the body, in the header tables (negative), past the debug info.
        for (table in listOf(0, 18, 1000, Int.MAX_VALUE, -1)) assertEquals(BAD_TABLE, error(this, switch(18, table = table)), "$table")
        assertEquals(BAD_TABLE, error(this, switch(18, max = 1000)))
        assertEquals(BAD_TABLE, error(this, switch(18, min = 0, max = 0xffffffffL)))
        assertEquals(BAD_TABLE, error(this, switch(18, min = 3, max = 2)))
    }

    @Test
    fun `string switches give their strings and are checked`() {
        for (version in listOf(98, 99)) {
            with(HbcAssembler(version)) {
                val read = read(image(stringSwitch(1 to 18, 2 to 20)).build())
                assertNull(read.result.errors.single())
                assertEquals(listOf(HbcSwitchCase(1, 18), HbcSwitchCase(2, 20)), read.code.getValue(0).first().cases)
                assertEquals(BAD_STRING, error(this, stringSwitch(3 to 18)))
                assertEquals(BAD_STRING, error(this, stringSwitch(-1 to 18)))
                assertEquals(BAD_TARGET, error(this, stringSwitch(1 to 19)))
                assertEquals(BAD_TABLE, error(this, stringSwitch(1 to 18, size = 1000)))
                assertEquals(BAD_TABLE, error(this, stringSwitch(1 to 18, size = 0xffffffffL)))
                assertEquals(BAD_TABLE, error(this, stringSwitch(1 to 18, table = 0)))
            }
        }
    }

    @Test
    fun `many switches on one table use up what the file allows`() = each {
        // 200 switches on the same 100 entries behind them: 20 000 entries in a file of a few thousand bytes.
        val length = HbcOpcodes.of(version).single { it.name == dense }.length
        val ret = ins("Ret", 0)
        val bodySize = 200 * length + ret.size
        var code = ByteArray(0)
        // Entries and default count from the instruction: 0 is each switch itself.
        for (i in 0 until 200) code += ins(dense, 0, ((bodySize + 3 and 3.inv()) - i * length).toLong(), 0, 0, 99)
        assertEquals(TABLE_LIMIT, error(this, Fn(code = code + ret, tables = ints(*IntArray(100)))))
        // One of them is within what the file allows.
        val one = ins(dense, 0, ((length + ret.size + 3) and 3.inv()).toLong(), 0, 0, 99) + ret
        assertNull(error(this, Fn(code = one, tables = ints(*IntArray(100)))))
    }

    @Test
    fun `a switch with a bad table takes nothing from what the others may use`() = each {
        fun build(count: Int) = image(switch(18, max = count - 1L, table = 0), switch(18, 20)).build()
        // As many entries as the whole file allows; the count changes no size.
        val bytes = build(build(1).size / 4)
        assertEquals(listOf(BAD_TABLE, null), read(bytes).result.errors.toList())
    }

    @Test
    fun `switch cases are decoded when they are asked for`() = each {
        val cases = read(image(switch(18, 20)).build()).code.getValue(0).first().cases
        assertEquals(2, cases.size)
        assertEquals(cases[1], cases[1])
        assertNotSame(cases[1], cases[1], "no object kept per entry")
    }

    @Test
    fun `exception handlers must name instructions of the body`() = each {
        val code = ins("Mov", 0, 0) + ins("Mov", 0, 0) + ins("Ret", 0)
        fun handled(vararg handlers: Triple<Int, Int, Int>, large: Boolean = version != 96, count: Int? = null) =
            error(this, Fn(code = code, handlers = handlers.toList(), large = large, count = count))
        assertNull(handled(Triple(0, 3, 6)))
        assertNull(handled(Triple(3, 8, 0), Triple(0, 0, 0)))
        assertNull(handled())
        for (bad in listOf(Triple(1, 3, 6), Triple(0, 4, 6), Triple(0, 3, 7), Triple(0, 3, 8), Triple(6, 3, 0),
            Triple(8, 8, 0), Triple(0, 9, 0), Triple(-1, 3, 0), Triple(0, -1, 0), Triple(0, 3, -1))) {
            assertEquals(BAD_TARGET, handled(bad), "$bad")
        }
        assertEquals(BAD_TABLE, handled(Triple(0, 3, 6), count = 2000))
        assertEquals(BAD_TABLE, handled(Triple(0, 3, 6), count = -1))
        if (version == 96) {
            assertNull(handled(Triple(0, 3, 6), large = true))
            val image = image(Fn(code = code, handlers = listOf(Triple(0, 3, 6))))
            val bytes = image.build()
            val info = 128 + 8
            // In the tables, not aligned, past the debug info, nowhere.
            for (at in listOf(0, 128, image.exceptionTables[0] + 2, bytes.size - 20, 0x1ffffff)) {
                // The word also holds the frame size, 1.
                assertEquals(BAD_TABLE, read(patch(bytes, info, at or (1 shl 25))).result.errors.single(), "info at $at")
            }
        } else {
            // The flag without a large header: there is no place for the table.
            assertEquals(BAD_TABLE, handled(Triple(0, 3, 6), large = false))
        }
    }

    @Test
    fun `string, function and BigInt indexes must exist`() = each {
        val ret = ins("Ret", 0)
        assertNull(code(ins("LoadConstString", 0, 2), ret))
        assertEquals(BAD_STRING, code(ins("LoadConstString", 0, 3), ret))
        assertEquals(BAD_STRING, code(ins("LoadConstStringLongIndex", 0, 0xffffffffL), ret))
        assertNull(code(ins("CreateClosure", 0, 0, 0), ret))
        assertEquals(BAD_FUNCTION, code(ins("CreateClosure", 0, 0, 1), ret))
        if (version != 96) {
            for (name in listOf("CreateBaseClass", "CreateBaseClassLongIndex")) {
                assertNull(code(ins(name, 0, 0, 0, 0), ret), name)
                assertEquals(BAD_FUNCTION, code(ins(name, 0, 0, 0, 1), ret), name)
            }
            for (name in listOf("CreateDerivedClass", "CreateDerivedClassLongIndex")) {
                assertNull(code(ins(name, 0, 0, 0, 0, 0), ret), name)
                assertEquals(BAD_FUNCTION, code(ins(name, 0, 0, 0, 0, 1), ret), name)
            }
        }
        assertEquals(BAD_BIGINT, code(ins("LoadConstBigInt", 0, 0), ret))
        val image = image(Fn(code = ins("LoadConstBigInt", 0, 0) + ret)).also { it.bigints = 1 }
        assertNull(read(image.build()).result.errors.single())
    }

    @Test
    fun `a shared body is visited once, and each function's own exception table is checked`() = each {
        val code = ins("Mov", 0, 0) + ins("Ret", 0)
        val good = listOf(Triple(0, 3, 3))
        val bad = listOf(Triple(0, 3, 4))
        val large = version != 96
        val read = read(
            image(
                Fn(code = code, handlers = bad, large = large),
                Fn(code = code, at = 0, handlers = good, large = large),
                Fn(code = code, at = 0),
                Fn(code = ins("Ret", 0)),
            ).build(),
        )
        assertEquals(listOf(BAD_TARGET, null, null, null), read.result.errors.toList())
        assertEquals(mapOf(1 to 2, 3 to 1), read.code.mapValues { it.value.size })
        // The shared body does not count: not every function of it could be analysed.
        assertEquals(2, read.result.analysedBytes)
    }

    @Test
    fun `the frame of each function must hold the registers its body names`() = each {
        val code = ins("Mov", 0, 7) + ins("Ret", 0)
        val image = image(Fn(code = code, registers = 7), Fn(code = code, at = 0, registers = 8))
        val read = read(image.build())
        assertEquals(listOf(BAD_REGISTER, null), read.result.errors)
        assertEquals(setOf(1), read.code.keys)
        assertEquals(0, read.result.analysedBytes)
    }

    @Test
    fun `an empty body is no error, has no handlers and does not disturb one at the same place`() = each {
        // The table of the first function, which nothing checks, claims more handlers than the file has bytes.
        val empty = Fn(size = 0, large = version != 96, handlers = listOf(Triple(9, 9, 9)), count = 1_000_000)
        val read = read(image(empty, Fn(code = ins("Ret", 0), at = 0), Fn(size = 0)).build())
        assertEquals(listOf<HbcCodeError?>(null, null, null), read.result.errors.toList())
        assertEquals(List(3) { emptyList<HbcHandler>() }, read.result.handlers.toList())
        assertEquals(setOf(1), read.code.keys)
        assertEquals(2, read.result.analysedBytes)
    }

    private companion object {
        val FUNCTION = Regex("""^\w*<.*>\(\d+ params""")
        val LABEL = Regex("""(L\d+):""")
        val HANDLER = Regex("""\d+: start = (L\d+), end = (L\d+), target = (L\d+)""")
        val CASE = Regex("""   "(.*)" : (L\d+)""")

        /** One printed operand: a string (perhaps cut), a function, or anything else up to the next comma. */
        val OPERAND = Regex(""""(\\.|[^"\\])*"(\.\.\.)?( \([^)]*\))?|\w*Function<[^,]*>|[^,]+""")
    }
}
