package dev.cbomatic.analyzers.hermes

import dev.cbomatic.analyzers.hermes.HbcImage.Fn
import dev.cbomatic.analyzers.hermes.HbcImage.Str
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.random.Random
import kotlin.test.assertTrue

/** Takes its choices from [data], one byte for each; then from a fixed sequence that depends on [data]. */
internal class HbcChoices(private val data: ByteArray) : Random() {
    private var at = 0
    private val more = Random(data.contentHashCode())

    override fun nextBits(bitCount: Int): Int = more.nextBits(bitCount)

    override fun nextBoolean(): Boolean = nextInt(0, 2) == 1

    override fun nextInt(until: Int): Int = nextInt(0, until)

    override fun nextInt(from: Int, until: Int): Int =
        if (at < data.size) from + (data[at++].toInt() and 0xff) % (until - from) else more.nextInt(from, until)
}

/**
 * Makes one function for [version] by [random], runs it and compares every call with what the dataflow says about it. The
 * world outside the function does its worst: whenever it gets control it may change every object and variable it can
 * reach.
 */
internal class HbcSimulation(private val version: Int, private val random: Random) {
    /** A value while the function runs. Two objects are the same only if they are the same object. */
    private sealed interface Real

    private data class Plain(val value: HbcValue) : Real

    /** Something from outside; it has getters and setters. */
    private class Foreign : Real

    /** An object, or an array, whose keys are its indexes. */
    private class Thing(val site: Int, val array: Boolean = false) : Real {
        val fields = linkedMapOf<String, Real>()
    }

    private class Variables(val site: Int) : Real {
        val slots = arrayOfNulls<Real>(SLOTS)
    }

    private class Function(val scope: Real) : Real

    private class Thrown : Exception(null, null, false, false)

    /** Literals one after the other, as a buffer holds them; one can be read from where an entry starts. */
    private class Buffer {
        private var bytes = ByteArray(0)
        private val starts = mutableListOf<Pair<Int, Int>>()
        private val all = mutableListOf<HbcValue>()

        fun add(entry: ByteArray, values: List<HbcValue>) {
            starts += bytes.size to all.size
            bytes += entry
            all += values
        }

        fun bytes(): ByteArray = bytes

        /** The offset of an entry with [count] literals from there on. */
        fun offset(random: Random, count: Int): Long = starts.filter { all.size - it.second >= count }.random(random).first.toLong()

        fun read(offset: Int, count: Int): List<HbcValue> {
            val from = starts.single { it.first == offset }.second
            return all.subList(from, from + count)
        }
    }

    private val old = version == 96
    private val asm = HbcAssembler(version)
    private val keys = Buffer()
    private val values = Buffer()
    private val shapes = mutableListOf<Pair<Int, Int>>()

    /** How many arguments were compared, and of how many the dataflow knew something. */
    var checked = 0
        private set
    var known = 0
        private set

    /** Of these, the closures that were said to have no environment. */
    var withoutScope = 0
        private set

    fun check(runs: Int) {
        literals()
        val image = asm.image(program())
        image.strings = (listOf("global") + NAMES + List(WORDS) { "word $it" }).map { Str(it) }
        image.keys = keys.bytes()
        if (old) image.objectValues = values.bytes()
        image.values = values.bytes()
        image.shapes = shapes
        val file = HbcFile.read(image.build())
        val code = mutableListOf<HbcInstruction>()
        val result = HbcCode.read(file) { _, instruction -> code += instruction }
        assertTrue(result.errors.all { it == null }, "the program must be valid code")
        val read = HbcRender(file)
        val calls = read.facts(0).filterIsInstance<HbcFact.Call>().associateBy { it.offset }
        repeat(runs) { Run(file, code, calls, result.handlers[0].single()).run() }
    }

    // ---- the program -----------------------------------------------------------------------------------------------

    private fun word() = random.nextInt(FIRST_WORD, FIRST_WORD + WORDS)

    private fun literals() {
        fun short(vararg strings: Int) = byteArrayOf((0x50 or strings.size).toByte()) +
            strings.flatMap { listOf(it.toByte(), 0) }.toByteArray()
        fun text(vararg strings: Int) = strings.map { HbcValue.Text(it) }
        repeat(5) {
            // Some literals have a key twice.
            val some = IntArray(1 + random.nextInt(3)) { 1 + random.nextInt(NAMES.size) }
            keys.add(short(*some), text(*some))
        }
        repeat(10) {
            val number = random.nextInt(INDEXES)
            when (random.nextInt(9)) {
                0 -> values.add(byteArrayOf(0x01), listOf(HbcValue.Null))
                1 -> values.add(byteArrayOf(0x11), listOf(HbcValue.Bool(true)))
                2 -> values.add(byteArrayOf(0x21), listOf(HbcValue.Bool(false)))
                3 -> values.add(byteArrayOf(0x71, number.toByte(), 0, 0, 0), listOf(HbcValue.Number(number.toDouble())))
                4 -> {
                    val bytes = ByteBuffer.allocate(9).order(ByteOrder.LITTLE_ENDIAN).put(0x31).putDouble(number + 0.5).array()
                    values.add(bytes, listOf(HbcValue.Number(number + 0.5)))
                }
                // The tag that means undefined in 98 and 99 is a string of one byte in 96.
                5 -> word().let { word ->
                    if (old) values.add(byteArrayOf(0x61, word.toByte()), text(word)) else values.add(byteArrayOf(0x61), listOf(HbcValue.Undefined))
                }
                else -> IntArray(1 + random.nextInt(3)) { word() }.let { values.add(short(*it), text(*it)) }
            }
        }
        if (!old) repeat(4) {
            val count = 1 + random.nextInt(3)
            shapes += keys.offset(random, count).toInt() to count
        }
    }

    /** What a register probably holds: a random operand would mostly be `undefined`, and the run would end there. */
    private enum class Kind { OTHER, OBJECT, LITERAL, SCOPE, NOTHING }

    private fun program(): Fn {
        val kinds = Array(REGISTERS) { Kind.OTHER }
        fun register() = random.nextInt(REGISTERS)
        fun one(vararg wanted: Kind): Long {
            val fitting = kinds.indices.filter { kinds[it] in wanted }
            return (if (fitting.isEmpty() || random.nextInt(16) == 0) register() else fitting[random.nextInt(fitting.size)]).toLong()
        }
        fun thing() = one(Kind.OBJECT, Kind.LITERAL)
        fun any() = register().toLong()
        fun to(kind: Kind): Long = register().also { kinds[it] = kind }.toLong()
        fun name() = 1L + random.nextInt(NAMES.size)
        fun slot() = random.nextInt(SLOTS).toLong()
        fun index() = random.nextInt(INDEXES).toLong()

        fun literal(): ByteArray {
            val count = 1 + random.nextInt(3)
            if (old) {
                val (from, values) = keys.offset(random, count) to values.offset(random, count)
                return asm.ins("NewObjectWithBuffer", to(Kind.LITERAL), 0, count.toLong(), from, values)
            }
            val shape = random.nextInt(shapes.size)
            return asm.ins("NewObjectWithBuffer", to(Kind.LITERAL), shape.toLong(), values.offset(random, shapes[shape].second))
        }

        fun array(): ByteArray {
            val count = 1 + random.nextInt(3)
            return asm.ins("NewArrayWithBuffer", to(Kind.OBJECT), 0, count.toLong(), values.offset(random, count))
        }

        /** An operand is chosen before the register that the instruction writes. */
        fun read(name: String, from: Long, vararg more: Long) = asm.ins(name, to(Kind.OTHER), from, *more)

        /** Null for a jump. */
        fun instruction(): ByteArray? = when (random.nextInt(if (old) 34 else 38)) {
            0, 1 -> asm.ins("LoadConstString", to(Kind.OTHER), word().toLong())
            2 -> if (random.nextInt(2) == 0) asm.ins("LoadConstUInt8", to(Kind.OTHER), index()) else asm.ins("LoadConstUndefined", to(Kind.NOTHING))
            3, 4 -> asm.ins("NewObject", to(Kind.OBJECT))
            5, 6 -> literal()
            7 -> array()
            8, 9 -> register().let { from -> asm.ins("Mov", to(kinds[from]), from.toLong()) }
            10 -> asm.ins("LoadParam", to(Kind.OTHER), slot())
            11, 12, 13, 14 -> asm.ins(if (old) "PutById" else "PutByIdLoose", thing(), any(), 0, name())
            15, 16 -> read("GetById", thing(), 0, name())
            17, 18 -> asm.ins(if (old) "PutOwnByIndex" else "DefineOwnByIndex", thing(), any(), index())
            19 -> asm.ins(if (old) "PutByVal" else "PutByValLoose", thing(), any(), any())
            20 -> read("GetByVal", thing(), any())
            21 -> to(Kind.SCOPE).let { if (old) asm.ins("CreateEnvironment", it) else asm.ins("CreateFunctionEnvironment", it, SLOTS.toLong()) }
            22, 23 -> asm.ins("StoreToEnvironment", one(Kind.SCOPE), slot(), any())
            24 -> read("LoadFromEnvironment", one(Kind.SCOPE), slot())
            25 -> read("CreateClosure", one(Kind.SCOPE, Kind.NOTHING), 0)
            26, 27, 28, 29 -> any().let { callee -> any().let { a -> any().let { b -> read("Call2", callee, a, b) } } }
            30 -> if (random.nextInt(4) == 0) asm.ins("Throw", any()) else null
            31, 32, 33 -> null
            34 -> read("GetByIndex", thing(), index())
            35 -> read("GetOwnBySlotIdx", one(Kind.LITERAL), slot())
            else -> asm.ins("PutOwnBySlotIdx", one(Kind.LITERAL), any(), slot())
        }
        val start = listOf(literal(), array(), asm.ins("NewObject", to(Kind.OBJECT)))
        val parts = List<(Long) -> ByteArray>(SIZE) { i ->
            val made = if (i < start.size) start[i] else instruction()
            val condition = any()
            if (made != null) { _ -> made } else { way -> asm.ins("JmpTrueLong", way, condition) }
        } + { _: Long -> asm.ins("Ret", 0) }
        val offsets = parts.map { it(0).size }.runningFold(0) { sum, next -> sum + next }
        var code = ByteArray(0)
        parts.forEachIndexed { i, part -> code += part((offsets[random.nextInt(SIZE + 1)] - offsets[i]).toLong()) }
        val (from, to) = List(2) { random.nextInt(SIZE + 1) }.sorted()
        val handler = Triple(offsets[from], offsets[to], offsets[random.nextInt(SIZE)])
        return Fn(code = code, registers = 40, handlers = listOf(handler), large = true)
    }

    // ---- one run ---------------------------------------------------------------------------------------------------

    private inner class Run(
        private val file: HbcFile,
        private val code: List<HbcInstruction>,
        private val calls: Map<Int, HbcFact.Call>,
        private val handler: HbcHandler,
    ) {
        private val registers = Array<Real>(REGISTERS) { NOTHING }
        private val outside = LinkedHashSet<Real>()
        private val latest = HashMap<Int, Real>()
        private val parameters = List(SLOTS) { Foreign() }

        private fun leave(value: Real) {
            if (value is Plain || value is Foreign || !outside.add(value)) return
            when (value) {
                is Thing -> value.fields.values.forEach { leave(it) }
                is Variables -> value.slots.forEach { slot -> slot?.let { leave(it) } }
                is Function -> leave(value.scope)
            }
        }

        private fun any(): Real = when (random.nextInt(4)) {
            0 -> Plain(HbcValue.Text(word()))
            1 -> Foreign()
            else -> outside.filter { it !is Variables }.let { if (it.isEmpty()) NOTHING else it[random.nextInt(it.size)] }
        }

        private fun key(): String = KEYS[random.nextInt(KEYS.size)]

        /** The world outside has control. */
        private fun disturb() {
            for (one in outside.toList()) {
                if (random.nextInt(3) == 0) continue
                if (one is Thing) one.fields[key()] = any()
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

        private fun get(from: Real, key: () -> String): Real {
            if (from == NOTHING || from == NULL) throw Thrown()
            val name = key()
            if (from is Thing) return from.fields[name] ?: NOTHING
            disturb()
            return any()
        }

        private fun put(to: Real, key: () -> String, value: Real) {
            if (to == NOTHING || to == NULL) throw Thrown()
            val name = key()
            if (to is Thing) {
                to.fields[name] = value
            } else {
                leave(value)
                disturb()
            }
        }

        /** The name that [key] becomes; an object does that with its `toString`. */
        private fun name(key: Real): String {
            if (key !is Plain) {
                leave(key)
                disturb()
                return key()
            }
            return when (val value = key.value) {
                is HbcValue.Text -> file.strings[value.string].text()
                is HbcValue.Number -> value.value.toString().removeSuffix(".0")
                else -> value.toString()
            }
        }

        /** The offset to go on at, -1 for the next instruction, or null at the end. */
        private fun step(i: HbcInstruction): Int? {
            fun n(index: Int) = i.operand(index).toInt()
            fun r(index: Int) = registers[n(index)]
            fun set(value: Real) {
                registers[n(0)] = value
            }
            fun make(value: Real) = set(value.also { latest[i.offset] = it })
            fun text(index: Int) = file.strings[n(index)].text()
            when (i.opcode.name) {
                "LoadConstString" -> set(Plain(HbcValue.Text(n(1))))
                "LoadConstUInt8" -> set(Plain(HbcValue.Number(n(1).toDouble())))
                "LoadConstUndefined" -> set(NOTHING)
                "LoadParam" -> set(parameters[n(1)])
                "Mov" -> set(r(1))
                "NewObject" -> make(Thing(i.offset))
                "NewObjectWithBuffer" -> {
                    val (keyOffset, count) = if (old) n(3) to n(2) else shapes[n(1)]
                    val thing = Thing(i.offset)
                    val found = values.read(n(if (old) 4 else 2), count)
                    keys.read(keyOffset, count).forEachIndexed { at, key ->
                        thing.fields[file.strings[(key as HbcValue.Text).string].text()] = Plain(found[at])
                    }
                    make(thing)
                }
                "NewArrayWithBuffer" -> {
                    val thing = Thing(i.offset, array = true)
                    values.read(n(3), n(2)).forEachIndexed { at, value -> thing.fields["$at"] = Plain(value) }
                    make(thing)
                }
                "CreateFunctionEnvironment" -> make(Variables(i.offset))
                "CreateEnvironment" -> make(Variables(i.offset))
                "CreateClosure" -> set(Function(r(1)))
                "StoreToEnvironment" -> (r(0) as? Variables ?: return null).slots[n(1)] = r(2)
                "LoadFromEnvironment" -> set((r(1) as? Variables ?: return null).slots[n(2)] ?: NOTHING)
                "GetById" -> set(get(r(1), { text(3) }))
                "GetByIndex" -> set(get(r(1), { "${n(2)}" }))
                "GetByVal" -> r(2).let { key -> set(get(r(1), { name(key) })) }
                "PutById", "PutByIdLoose" -> put(r(0), { text(3) }, r(1))
                "PutOwnByIndex", "DefineOwnByIndex" -> put(r(0), { "${n(2)}" }, r(1))
                "PutByVal", "PutByValLoose" -> r(1).let { key -> put(r(0), { name(key) }, r(2)) }
                // The compiler uses places only where it knows the object.
                "GetOwnBySlotIdx" -> (place(r(1), n(2)) ?: return null).let { (thing, key) -> set(thing.fields.getValue(key)) }
                "PutOwnBySlotIdx" -> (place(r(0), n(2)) ?: return null).let { (thing, key) -> thing.fields[key] = r(1) }
                "Throw" -> {
                    leave(r(0))
                    throw Thrown()
                }
                "Call2" -> {
                    val arguments = listOf(r(2), r(3))
                    compare(i.offset, arguments)
                    arguments.forEach { leave(it) }
                    disturb()
                    make(any())
                }
                "JmpTrueLong" -> if (random.nextBoolean()) return i.target(0)
                "Ret" -> return null
                else -> error(i.opcode.name)
            }
            return -1
        }

        /** The object [value] and its key at place [index]; null if there is none. */
        private fun place(value: Real, index: Int): Pair<Thing, String>? {
            if (value !is Thing || value.array) return null
            return value.fields.keys.elementAtOrNull(index)?.let { value to it }
        }

        private fun compare(offset: Int, arguments: List<Real>) {
            val call = checkNotNull(calls[offset]) { "a call that runs has a fact" }
            call.arguments!!.zip(arguments).forEach { (said, real) ->
                checked++
                if (said != HbcValue.Unknown) known++
                if (said is HbcValue.Closure && said.scope == HbcScope.None) withoutScope++
                assertTrue(fits(said, real, call.objects, 0), "$version, call at $offset: $said is wrong\n$call\n${listing()}")
            }
        }

        private fun listing() = code.joinToString("\n") { i ->
            "${i.offset} ${i.opcode.name} " + i.opcode.operands.indices.joinToString { i.operand(it).toString() }
        } + "\n$handler"

        private fun fits(said: HbcValue, real: Real, objects: Map<Int, HbcObject>, depth: Int): Boolean = when (said) {
            is HbcValue.Text, is HbcValue.Number, is HbcValue.Bool, HbcValue.Null, HbcValue.Undefined -> real == Plain(said)
            is HbcValue.Param -> real === parameters[said.number.toInt()]
            is HbcValue.Result -> real === latest[said.offset] || real is Plain && real == latest[said.offset]
            is HbcValue.Closure -> real is Function && when (val scope = said.scope) {
                is HbcScope.Own -> real.scope === latest[scope.offset]
                HbcScope.None -> real.scope == NOTHING
                is HbcScope.Up, is HbcScope.Held -> false
                null -> true
            }
            is HbcValue.Environment -> real === latest[(said.scope as HbcScope.Own).offset]
            is HbcValue.OneOf -> said.values.any { fits(it, real, objects, depth) }
            is HbcValue.Made -> real is Thing && real === latest[said.offset] && real.site == said.offset &&
                (depth >= 3 || fits(objects.getValue(said.offset), real, objects, depth))
            // A name, or nothing.
            else -> true
        }

        private fun fits(said: HbcObject, real: Thing, objects: Map<Int, HbcObject>, depth: Int): Boolean =
            KEYS.all { key ->
                val field = said[key.toLongOrNull()?.let { HbcKey.Index(it) } ?: HbcKey.Name(key, 0)]
                val there = real.fields[key]
                if (there == null) field == null || field == HbcValue.Unknown else field != null && fits(field, there, objects, depth + 1)
            }
    }

    private companion object {
        const val SIZE = 30
        const val REGISTERS = 5
        const val SLOTS = 3
        const val WORDS = 4
        const val INDEXES = 4
        val NOTHING = Plain(HbcValue.Undefined)
        val NULL = Plain(HbcValue.Null)

        /** The names in the string table, of which the last is an index. */
        val NAMES = listOf("a", "b", "c", "0")
        val KEYS = NAMES + listOf("1", "2", "3")
        val FIRST_WORD = 1 + NAMES.size
    }
}
