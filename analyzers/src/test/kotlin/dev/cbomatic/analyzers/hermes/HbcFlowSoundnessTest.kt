package dev.cbomatic.analyzers.hermes

import dev.cbomatic.analyzers.hermes.HbcImage.Fn
import dev.cbomatic.analyzers.hermes.HbcImage.Str
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertTrue

/**
 * Runs random functions and compares every call with what the dataflow says about it. The world outside the function
 * does its worst: whenever it gets control it may change every object and variable it can reach. The seed is fixed.
 */
class HbcFlowSoundnessTest {
    /** A value while the function runs. Two of them are the same only if they are the same object. */
    private sealed interface Real

    private data class Word(val string: Int) : Real

    private data object Nothing : Real

    /** Something from outside; it has getters and setters. */
    private class Foreign : Real

    private class Thing(val site: Int) : Real {
        val fields = linkedMapOf<String, Real>()
    }

    private class Variables(val site: Int) : Real {
        val slots = arrayOfNulls<Real>(SLOTS)
    }

    private class Function(val scope: Real) : Real

    private class Thrown : Exception(null, null, false, false)

    private inner class Run(
        private val read: HbcRender,
        private val code: List<HbcInstruction>,
        private val handler: HbcHandler,
        private val random: Random,
    ) {
        private val calls = read.facts(0).filterIsInstance<HbcFact.Call>().associateBy { it.offset }
        private val registers = Array<Real>(REGISTERS) { Nothing }
        private val outside = LinkedHashSet<Real>()
        private val latest = HashMap<Int, Real>()
        private val parameters = List(3) { Foreign() }
        var checked = 0
        var known = 0

        private fun leave(value: Real) {
            if (value is Word || value is Nothing || value is Foreign || !outside.add(value)) return
            when (value) {
                is Thing -> value.fields.values.forEach { leave(it) }
                is Variables -> value.slots.forEach { slot -> slot?.let { leave(it) } }
                is Function -> leave(value.scope)
            }
        }

        private fun any(): Real = when (random.nextInt(4)) {
            0 -> Word(random.nextInt(FIRST_WORD, FIRST_WORD + WORDS))
            1 -> Foreign()
            else -> outside.filter { it !is Variables }.randomOrNull(random) ?: Nothing
        }

        /** The world outside has control. */
        private fun disturb() {
            for (one in outside.toList()) {
                if (random.nextInt(3) == 0) continue
                if (one is Thing) one.fields[KEYS.random(random)] = any()
                if (one is Variables) one.slots[random.nextInt(SLOTS)] = any()
            }
            if (random.nextInt(6) == 0) throw Thrown()
        }

        fun run() {
            var at = 0
            repeat(200) {
                val instruction = code[at]
                at = try {
                    val target = step(instruction) ?: return
                    if (target < 0) at + 1 else code.indexOfFirst { it.offset == target }
                } catch (_: Thrown) {
                    if (instruction.offset !in handler.start until handler.end) return
                    code.indexOfFirst { it.offset == handler.target }
                }
            }
        }

        /** The offset to go on at, -1 for the next instruction, or null at the end. */
        private fun step(i: HbcInstruction): Int? {
            fun n(index: Int) = i.operand(index).toInt()
            fun r(index: Int) = registers[n(index)]
            fun set(value: Real) {
                registers[n(0)] = value
            }
            fun key(index: Int) = read.file.strings[n(index)].text()
            when (i.opcode.name) {
                "LoadConstString" -> set(Word(n(1)))
                "LoadConstUndefined" -> set(Nothing)
                "LoadParam" -> set(parameters[n(1)])
                "Mov" -> set(r(1))
                "Catch" -> set(any())
                "NewObject" -> set(Thing(i.offset).also { latest[i.offset] = it })
                "CreateFunctionEnvironment" -> set(Variables(i.offset).also { latest[i.offset] = it })
                "CreateClosure" -> set(Function(r(1)))
                "StoreToEnvironment" -> (r(0) as? Variables)?.let { it.slots[n(1)] = r(2) } ?: return null
                "LoadFromEnvironment" -> set((r(1) as? Variables ?: return null).slots[n(2)] ?: Nothing)
                "GetById" -> when (val from = r(1)) {
                    Nothing -> throw Thrown()
                    is Thing -> set(from.fields[key(3)] ?: Nothing)
                    else -> {
                        disturb()
                        set(any())
                    }
                }
                "PutByIdLoose" -> when (val to = r(0)) {
                    Nothing -> throw Thrown()
                    is Thing -> to.fields[key(3)] = r(1)
                    else -> {
                        leave(r(1))
                        disturb()
                    }
                }
                "Throw" -> {
                    leave(r(0))
                    throw Thrown()
                }
                "Call2" -> {
                    val arguments = listOf(r(2), r(3))
                    compare(i.offset, arguments)
                    arguments.forEach { leave(it) }
                    disturb()
                    set(any().also { latest[i.offset] = it })
                }
                "JmpTrue" -> if (random.nextBoolean()) return i.target(0)
                "Jmp" -> return i.target(0)
                "Ret" -> return null
                else -> error(i.opcode.name)
            }
            return -1
        }

        private fun compare(offset: Int, arguments: List<Real>) {
            val call = checkNotNull(calls[offset]) { "a call that runs has a fact" }
            call.arguments!!.zip(arguments).forEach { (said, real) ->
                checked++
                if (said != HbcValue.Unknown) known++
                assertTrue(fits(said, real, call.objects, 0), "call at $offset: $said for $real\n$call\n${listing()}")
            }
        }

        private fun listing() = code.joinToString("\n") { i ->
            "${i.offset} ${i.opcode.name} " + i.opcode.operands.indices.joinToString { i.operand(it).toString() }
        } + "\n$handler"

        private fun fits(said: HbcValue, real: Real, objects: Map<Int, HbcObject>, depth: Int): Boolean = when (said) {
            is HbcValue.Text -> real == Word(said.string)
            HbcValue.Undefined -> real == Nothing
            is HbcValue.Param -> real === parameters[said.number.toInt()]
            is HbcValue.Result -> real === latest[said.offset] || real is Word && real == latest[said.offset]
            is HbcValue.Closure -> real is Function &&
                (said.scope as HbcScope.Own?)?.let { real.scope === latest[it.offset] } != false
            is HbcValue.Environment -> real === latest[(said.scope as HbcScope.Own).offset]
            is HbcValue.OneOf -> said.values.any { fits(it, real, objects, depth) }
            is HbcValue.Made -> real is Thing && real === latest[said.offset] && real.site == said.offset &&
                (depth >= 3 || fits(objects.getValue(said.offset), real, objects, depth))
            // A name, or nothing.
            else -> true
        }

        private fun fits(said: HbcObject, real: Thing, objects: Map<Int, HbcObject>, depth: Int): Boolean =
            KEYS.all { key ->
                val field = said[HbcKey.Name(key, 0)]
                val there = real.fields[key]
                if (there == null) field == null || field == HbcValue.Unknown else field != null && fits(field, there, objects, depth + 1)
            }
    }

    private fun program(asm: HbcAssembler, random: Random): Fn {
        fun register() = random.nextLong(REGISTERS.toLong())
        fun key() = 1L + random.nextInt(KEYS.size)
        val size = 30
        val parts = List<(Long) -> ByteArray>(size) {
            val (a, b, c) = Triple(register(), register(), register())
            val slot = random.nextLong(SLOTS.toLong())
            when (random.nextInt(18)) {
                0, 1 -> { _ -> asm.ins("LoadConstString", a, random(random)) }
                2, 3, 4 -> { _ -> asm.ins("NewObject", a) }
                5 -> { _ -> asm.ins("Mov", a, b) }
                6 -> { _ -> asm.ins("LoadParam", a, slot) }
                7, 8, 9 -> key().let { k -> { _ -> asm.ins("PutByIdLoose", a, b, 0, k) } }
                10, 11 -> key().let { k -> { _ -> asm.ins("GetById", a, b, 0, k) } }
                12 -> { _ -> asm.ins("CreateFunctionEnvironment", a, SLOTS.toLong()) }
                13 -> { _ -> asm.ins("StoreToEnvironment", a, slot, b) }
                14 -> { _ -> asm.ins("LoadFromEnvironment", a, b, slot) }
                15 -> { _ -> asm.ins("CreateClosure", a, b, 0) }
                16 -> { _ -> asm.ins("Call2", a, a, b, c) }
                else -> if (random.nextInt(8) == 0) { _ -> asm.ins("Throw", a) } else { way -> asm.ins("JmpTrue", way, a) }
            }
        } + { _: Long -> asm.ins("Ret", 0) }
        val sizes = parts.map { it(0).size }
        val offsets = sizes.runningFold(0) { sum, next -> sum + next }
        var code = ByteArray(0)
        parts.forEachIndexed { i, part ->
            // A short jump reaches 127 bytes: the instructions around it are near enough.
            code += part((offsets[random.nextInt(maxOf(0, i - 15), minOf(size, i + 15) + 1)] - offsets[i]).toLong())
        }
        val (from, to) = List(2) { random.nextInt(size + 1) }.sorted()
        val handler = Triple(offsets[from], offsets[to], offsets[random.nextInt(size)])
        return Fn(code = code, registers = 40, handlers = listOf(handler), large = true)
    }

    private fun random(random: Random) = random.nextLong(FIRST_WORD.toLong(), (FIRST_WORD + WORDS).toLong())

    @Test
    fun `what is said of a call is true each time it runs`() {
        val random = Random(20261227)
        var checked = 0
        var known = 0
        repeat(PROGRAMS) {
            val asm = HbcAssembler(98)
            val image = asm.image(program(asm, random))
            image.strings = (listOf("global") + KEYS + List(WORDS) { "word $it" }).map { Str(it) }
            val file = HbcFile.read(image.build())
            val code = mutableListOf<HbcInstruction>()
            val result = HbcCode.read(file) { _, instruction -> code += instruction }
            assertTrue(result.errors.all { it == null })
            val read = HbcRender(file)
            repeat(20) {
                val run = Run(read, code, result.handlers[0].single(), random)
                run.run()
                checked += run.checked
                known += run.known
            }
        }
        // The comparison is worth something only if the dataflow says something.
        println("HbcFlowSoundnessTest: $checked arguments, $known with a value")
        assertTrue(checked > 100_000 && known > checked / 5, "$known of $checked")
    }

    private companion object {
        const val REGISTERS = 5
        const val SLOTS = 3
        const val WORDS = 4
        const val PROGRAMS = 15_000
        val KEYS = listOf("a", "b", "c")
        val FIRST_WORD = 1 + KEYS.size
    }
}
