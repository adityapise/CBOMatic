package dev.cbomatic.analyzers.hermes

import dev.cbomatic.analyzers.hermes.HbcImage.Fn
import dev.cbomatic.analyzers.hermes.HbcImage.Str
import dev.cbomatic.analyzers.material.HermesFiles
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** The dataflow on instructions written by hand: what no real file shows, and what a hostile one may try. */
class HbcFlowTest {
    private class Jump(val name: String, val label: String, val operands: LongArray)

    private class Label(val name: String)

    /** One function for [version] with [FRAME] registers; a string is the index it has in [strings]. */
    private inner class Code(val version: Int) {
        val asm = HbcAssembler(version)
        val parts = mutableListOf<Any>()
        var strings = NAMES
        var handlers: List<Triple<String, String, String>> = emptyList()
        var values = ByteArray(0)
        var keys = ByteArray(0)
        var shapes = emptyList<Pair<Int, Int>>()

        fun s(text: String) = strings.indexOf(text).also { check(it >= 0) { text } }.toLong()

        fun ins(name: String, vararg operands: Long) {
            parts += asm.ins(name, *operands)
        }

        fun jump(name: String, label: String, vararg operands: Long) {
            parts += Jump(name, label, operands)
        }

        fun label(name: String) {
            parts += Label(name)
        }

        fun param(register: Long, number: Long) = ins("LoadParam", register, number)

        fun text(register: Long, text: String) = ins("LoadConstString", register, s(text))

        fun get(to: Long, from: Long, name: String) = ins("GetById", to, from, 0, s(name))

        fun put(to: Long, name: String, from: Long) =
            ins(if (version == 96) "PutById" else "PutByIdLoose", to, from, 0, s(name))

        /** Calls parameter 9 with undefined and [argument]. It uses registers 20 and 21. */
        fun tell(argument: Long) {
            param(20, 9)
            ins("LoadConstUndefined", 21)
            ins("Call2", 20, 20, 21, argument)
        }

        /** `{mode: 'ECB'}` in [register]; it uses register 21. */
        fun options(register: Long) {
            ins("NewObject", register)
            text(21, "ECB")
            put(register, "mode", 21)
        }

        fun ret() = ins("Ret", 0)

        fun fn(registers: Int = FRAME): Fn {
            val labels = mutableMapOf<String, Int>()
            var at = 0
            for (part in parts) when (part) {
                is ByteArray -> at += part.size
                is Jump -> at += HbcOpcodes.of(version).single { it.name == part.name }.length
                is Label -> labels[part.name] = at
            }
            val end = at
            at = 0
            var code = ByteArray(0)
            for (part in parts) {
                val bytes = when (part) {
                    is ByteArray -> part
                    is Jump -> asm.ins(part.name, (labels.getValue(part.label) - at).toLong(), *part.operands)
                    else -> ByteArray(0)
                }
                code += bytes
                at += bytes.size
            }
            val table = handlers.map { (a, b, c) -> Triple(labels.getValue(a), labels[b] ?: end, labels.getValue(c)) }
            return Fn(code = code, registers = registers, handlers = table.ifEmpty { null }, large = version != 96 && table.isNotEmpty())
        }

        fun image(vararg functions: Fn): HbcFile {
            val image = asm.image(*functions)
            image.strings = strings.map { Str(it, overflow = it.length > 254) }
            image.values = values
            image.keys = keys
            image.shapes = shapes
            return HbcFile.read(image.build())
        }
    }

    private fun code(version: Int, write: Code.() -> Unit): HbcRender {
        val code = Code(version).also { it.write() }
        return HbcRender(code.image(code.fn())).also { read ->
            assertEquals(listOf(null), read.checked.errors, "the test must be valid code")
            assertEquals(null, read.results.single().error)
        }
    }

    /** What parameter 9 is called with, in order. */
    private fun told(version: Int, write: Code.() -> Unit): List<String> = code(version, write).run { calls(facts(0)) }
        .filter { it.startsWith("p9(undefined, ") }.map { it.removePrefix("p9(undefined, ").removeSuffix(")") }

    private fun each(check: (Int) -> Unit) = HermesFiles.VERSIONS.forEach(check)

    @Test
    fun `these opcodes have no rule, and no others`() {
        val iterators = setOf("IteratorBegin", "IteratorNext", "IteratorClose", "GetPNameList", "GetNextPName")
        val new = iterators + setOf(
            "NewFastArray", "FastArrayLength", "FastArrayLoad", "FastArrayStore", "FastArrayPush", "FastArrayAppend",
            "PrivateIsIn", "AddOwnPrivateBySym", "GetOwnPrivateBySym", "PutOwnPrivateBySym", "TypedLoadParent",
        )
        for ((version, expected) in mapOf(96 to iterators, 98 to new, 99 to new)) {
            val rules = HbcRules.of(version)
            val without = HbcOpcodes.of(version).filter { rules[it.number] == HbcRule.NONE }.map { it.name }.toSet()
            assertEquals(expected, without, "$version")
        }
    }

    @Test
    fun `an opcode without a rule makes its registers unknown and lets the object escape`() = each { v ->
        assertEquals(listOf("{mode: 'ECB'}", "{...}", "?", "?"), told(v) {
            options(1)
            ins("Mov", 2, 1)
            ins("LoadConstZero", 3)
            ins("Mov", 4, 1)
            // The first call would change the object by itself, so it gets another one.
            options(5)
            tell(5)
            ins("IteratorBegin", 3, 1)
            tell(2)
            tell(1)
            tell(3)
            ret()
        })
    }

    @Test
    fun `an escaped object is known until other code can run, a getter is enough`() = each { v ->
        fun escaped(between: Code.() -> Unit) = told(v) {
            options(1)
            ins(if (v == 96) "GetEnvironment" else "GetParentEnvironment", 2, 0)
            ins("StoreToEnvironment", 2, 0, 1)
            param(3, 1)
            between()
            tell(1)
            ret()
        }
        assertEquals(listOf("{mode: 'ECB'}"), escaped { })
        assertEquals(listOf("{...}"), escaped { get(4, 3, "size") })
        assertEquals(listOf("{...}"), escaped { ins("Add", 4, 3, 3) })
        assertEquals(listOf("{...}"), escaped { put(3, "size", 3) })
        // It may be frozen by now: a later write proves nothing.
        assertEquals(listOf("{...}"), escaped {
            get(4, 3, "size")
            text(4, "CBC")
            put(1, "mode", 4)
        })
    }

    @Test
    fun `an object that becomes unknown in a join can be changed through the unknown value`() = each { v ->
        assertEquals(listOf("{...}"), told(v) {
            options(1)
            ins("Mov", 2, 1)
            param(3, 1)
            jump("JmpTrue", "same", 3)
            get(2, 3, "a")
            ins("Not", 2, 2)
            label("same")
            text(4, "CBC")
            put(2, "mode", 4)
            tell(1)
            ret()
        })
    }

    @Test
    fun `a write to one of two objects makes the field of both unknown`() = each { v ->
        assertEquals(listOf("{mode: ?}"), told(v) {
            options(1)
            options(2)
            ins("Mov", 3, 1)
            param(4, 1)
            jump("JmpTrue", "same", 4)
            ins("Mov", 3, 2)
            label("same")
            text(4, "CBC")
            put(3, "mode", 4)
            tell(1)
            ret()
        })
    }

    @Test
    fun `what a write to one of two objects may have replaced can still be changed`() = each { v ->
        // x = {mode: 'ECB'}, a = {a: x}, b = {a: v}, o = c ? a : b; o.a = v; a.a.mode = 'CBC': that is x if o was b.
        assertEquals(listOf("{...}"), told(v) {
            options(1)
            param(5, 1)
            ins("NewObject", 2)
            put(2, "a", 1)
            ins("NewObject", 3)
            put(3, "a", 5)
            ins("Mov", 4, 2)
            jump("JmpTrue", "same", 5)
            ins("Mov", 4, 3)
            label("same")
            put(4, "a", 5)
            get(7, 2, "a")
            text(8, "CBC")
            put(7, "mode", 8)
            tell(1)
            ret()
        })
    }

    @Test
    fun `what a write to one of two environments may have replaced can still be changed`() = each { v ->
        fun Code.environment(register: Long) =
            if (v == 96) ins("CreateEnvironment", register) else ins("CreateFunctionEnvironment", register, 1)
        assertEquals(listOf("{...}"), told(v) {
            options(1)
            param(5, 1)
            environment(2)
            ins("StoreToEnvironment", 2, 0, 1)
            environment(3)
            ins("StoreToEnvironment", 3, 0, 5)
            ins("Mov", 4, 2)
            jump("JmpTrue", "same", 5)
            ins("Mov", 4, 3)
            label("same")
            ins("StoreToEnvironment", 4, 0, 5)
            ins("LoadFromEnvironment", 7, 2, 0)
            text(8, "CBC")
            put(7, "mode", 8)
            tell(1)
            ret()
        })
    }

    @Test
    fun `a function has no environment only where that is proven`() = each { v ->
        fun scope(write: Code.() -> Unit): HbcScope? = code(v) {
            write()
            ins("CreateClosure", 2, 1, 0)
            ret()
        }.facts(0).filterIsInstance<HbcFact.Child>().single().scope
        assertEquals(HbcScope.None, scope { ins("LoadConstUndefined", 1) })
        assertEquals(null, scope { ins("LoadConstNull", 1) })
        assertEquals(null, scope { param(1, 1) })
        val environment = if (v == 96) "CreateEnvironment" else "CreateFunctionEnvironment"
        val size = if (v == 96) longArrayOf() else longArrayOf(1)
        assertEquals(HbcScope.Own(0), scope { ins(environment, 1, *size) })
        // Undefined on one way and an environment on the other.
        assertEquals(null, scope {
            ins("LoadConstUndefined", 1)
            param(3, 1)
            jump("JmpTrue", "none", 3)
            ins(environment, 1, *size)
            label("none")
        })
        if (v != 96) {
            fun parent(write: Code.() -> Unit) = code(v) {
                write()
                ins("CreateEnvironment", 2, 1, 1)
                // One above: there is none, so nothing is known of it.
                ins("GetEnvironment", 3, 2, 1)
                ins("StoreToEnvironment", 3, 0, 1)
                ret()
            }.facts(0)
            val none = parent { ins("LoadConstUndefined", 1) }
            assertEquals(HbcScope.None, none.filterIsInstance<HbcFact.Scope>().single().parent)
            assertEquals(null, none.filterIsInstance<HbcFact.SlotWrite>().single().scope)
            assertEquals(null, parent { param(1, 1) }.filterIsInstance<HbcFact.Scope>().single().parent)
        }
    }

    @Test
    fun `an environment that lost its parent in a join still leads to it`() {
        // In 96 nothing reads the parent of an environment made here.
        for (v in listOf(98, 99)) assertEquals(listOf("{...}"), told(v) {
            param(5, 1)
            for (register in 1L..3L) ins("LoadConstNull", register)
            label("loop")
            ins("CreateFunctionEnvironment", 1, 1)
            options(2)
            ins("StoreToEnvironment", 1, 0, 2)
            // Where this is left out, the inner environment is that of an earlier round, and so is its parent.
            jump("JmpTrue", "join", 5)
            ins("CreateEnvironment", 3, 1, 1)
            label("join")
            jump("JmpTrue", "loop", 5)
            ins("GetEnvironment", 4, 3, 1)
            ins("LoadFromEnvironment", 6, 4, 0)
            text(7, "CBC")
            put(6, "mode", 7)
            tell(2)
            ret()
        })
    }

    @Test
    fun `a new prototype can have setters, which get every later write`() = each { v ->
        assertEquals(listOf("{...}", "{...}"), told(v) {
            ins("NewObject", 1)
            options(2)
            put(1, "__proto__", 2)
            text(3, "ECB")
            put(1, "mode", 3)
            tell(1)
            tell(2)
            ret()
        })
    }

    @Test
    fun `reading an unknown key can give any object of the fields`() = each { v ->
        assertEquals(listOf("{...}"), told(v) {
            options(1)
            ins("NewObject", 2)
            put(2, "a", 1)
            param(3, 1)
            ins("GetByVal", 4, 2, 3)
            text(5, "CBC")
            put(4, "mode", 5)
            tell(1)
            ret()
        })
    }

    @Test
    fun `the first handler of the table wins, and only its state counts`() = each { v ->
        assertEquals(listOf("'ECB'"), told(v) {
            param(3, 1)
            text(1, "ECB")
            label("try")
            get(2, 3, "a")
            label("end")
            text(1, "CBC")
            ret()
            label("first")
            ins("Catch", 2)
            tell(1)
            ret()
            label("second")
            ins("Catch", 2)
            text(1, "CBC")
            tell(1)
            ret()
            handlers = listOf(Triple("try", "end", "first"), Triple("try", "end", "second"))
        })
    }

    @Test
    fun `a handler sees what a call did before it threw`() = each { v ->
        assertEquals(listOf("{...}", "{...}"), told(v) {
            options(1)
            label("try")
            tell(1)
            label("end")
            ret()
            label("catch")
            ins("Catch", 2)
            tell(1)
            ret()
            handlers = listOf(Triple("try", "end", "catch"))
        }.let { listOf(it.last(), it.last()) })
    }

    @Test
    fun `a thrown object is what the handler catches`() = each { v ->
        assertEquals(listOf("{...}"), told(v) {
            options(1)
            label("try")
            ins("Throw", 1)
            label("catch")
            ins("Catch", 2)
            text(3, "CBC")
            put(2, "mode", 3)
            tell(1)
            ret()
            handlers = listOf(Triple("try", "catch", "catch"))
        })
    }

    @Test
    fun `short calls overwrite the registers of the callee's frame`() = each { v ->
        // Of 30 registers, the two arguments of Call2 go to 23 and 22 in 96, to 22 and 21 in 98 and 99.
        val lowest = if (v == 96) 22L else 21L
        assertEquals(listOf("'CBC'", "'ECB'", "?"), told(v) {
            text(lowest - 1 - 10, "ECB")
            text(lowest, "ECB")
            text(1, "CBC")
            param(2, 9)
            ins("LoadConstUndefined", 3)
            ins("Call2", 4, 2, 3, 1)
            ins("Call2", 4, 2, 3, lowest - 11)
            ins("Call2", 4, 2, 3, lowest)
            ret()
        })
    }

    @Test
    fun `more arguments than the frame can hold are not known`() = each { v ->
        val read = code(v) {
            param(1, 1)
            ins("Call", 2, 1, 200)
            ins("CallBuiltin", 2, 3, 2)
            ret()
        }
        assertEquals(listOf("p1(...)", "builtin 3 ?(undefined, ?)"), read.calls(read.facts(0)))
    }

    @Test
    fun `a set has at most 16 values`() = each { v ->
        fun choose(count: Int) = told(v) {
            strings = NAMES + (0 until 20).map { "v$it" }
            param(3, 1)
            for (i in 0 until count) {
                text(1, "v$i")
                jump("JmpTrueLong", "end", 3)
            }
            ins("Unreachable")
            label("end")
            tell(1)
            ret()
        }.single()
        assertEquals((0 until 16).map { "'v$it'" }.sorted().joinToString(" | ", "<", ">"), choose(16))
        assertEquals("?", choose(17))
    }

    @Test
    fun `an object keeps 64 fields and says that there are more`() = each { v ->
        fun fields(count: Int) = told(v) {
            strings = NAMES + (0 until 65).map { "f%02d".format(it) }
            ins("NewObject", 1)
            text(2, "ECB")
            for (i in 0 until count) put(1, "f%02d".format(i), 2)
            tell(1)
            get(3, 1, "f%02d".format(count - 1))
            ret()
        }.single()
        val all = (0 until 64).joinToString { "f%02d: 'ECB'".format(it) }
        assertEquals("{$all}", fields(64))
        assertEquals("{$all, ...}", fields(65))
    }

    @Test
    fun `a path has at most 8 names`() = each { v ->
        assertEquals(listOf("p1" + ".a".repeat(8), "?"), told(v) {
            param(1, 1)
            repeat(8) { get(1, 1, "a") }
            ins("Mov", 2, 1)
            tell(2)
            get(1, 1, "a")
            tell(1)
            ret()
        })
    }

    @Test
    fun `the same key as text and as number is one key`() = each { v ->
        assertEquals(listOf("['CBC']", "'CBC'"), told(v) {
            ins("NewObject", 1)
            text(2, "ECB")
            ins(if (v == 96) "PutOwnByIndex" else "DefineOwnByIndex", 1, 2, 0)
            text(2, "CBC")
            text(3, "0")
            ins(if (v == 96) "PutByVal" else "PutByValLoose", 1, 3, 2)
            ins("LoadConstZero", 3)
            ins("GetByVal", 4, 1, 3)
            tell(1)
            tell(4)
            ret()
        })
    }

    @Test
    fun `a write through super goes to neither object for certain`() {
        for (v in listOf(98, 99)) {
            assertEquals(listOf("{...}", "{...}"), told(v) {
                options(1)
                options(2)
                text(3, "mode")
                text(4, "CBC")
                ins("PutByValWithReceiver", 1, 3, 4, 2, 1)
                tell(1)
                tell(2)
                ret()
            })
        }
    }

    @Test
    fun `two strings with the same text are one key`() = each { v ->
        assertEquals(listOf("{mode: 'CBC'}"), told(v) {
            strings = NAMES + "mode"
            options(1)
            text(2, "CBC")
            ins(if (v == 96) "PutById" else "PutByIdLoose", 1, 2, 0, strings.lastIndexOf("mode").toLong())
            tell(1)
            ret()
        })
    }

    @Test
    fun `a new prototype, a shorter array, a deleted field and an accessor leave nothing known`() = each { v ->
        fun after(change: Code.() -> Unit) = told(v) {
            options(1)
            param(3, 1)
            change()
            tell(1)
            ret()
        }.single()
        assertEquals("{...}", after { put(1, "__proto__", 3) })
        assertEquals("{...}", after {
            ins("NewArray", 1, 1)
            text(2, "ECB")
            ins(if (v == 96) "PutOwnByIndex" else "DefineOwnByIndex", 1, 2, 0)
            ins("LoadConstZero", 2)
            put(1, "length", 2)
        })
        assertEquals("{...}", after {
            text(2, "mode")
            if (v == 96) ins("DelByVal", 4, 1, 2) else ins("DelByVal", 4, 1, 2, 0)
        })
        assertEquals("{...}", after {
            text(2, "mode")
            ins(if (v == 96) "PutOwnGetterSetterByVal" else "DefineOwnGetterSetterByVal", 1, 2, 3, 3, 1)
        })
    }

    @Test
    fun `places of a literal are used only if its keys are different names`() {
        fun literal(version: Int, first: Int, second: Int) = told(version) {
            strings = NAMES + listOf("mode", "Aa", "BB")
            shapes = listOf(0 to 2)
            // Two short strings, by index; the values are true and true.
            keys = byteArrayOf(0x52, first.toByte(), 0, second.toByte(), 0)
            values = byteArrayOf(0x12)
            ins("NewObjectWithBuffer", 1, 0, 0)
            text(2, "ECB")
            ins("PutOwnBySlotIdx", 1, 2, 1)
            tell(1)
            ret()
        }.single()
        for (v in listOf(98, 99)) {
            val mode = NAMES.indexOf("mode")
            assertEquals("{mode: true, size: 'ECB'}", literal(v, mode, NAMES.indexOf("size")))
            assertEquals("{...}", literal(v, mode, NAMES.size), "the same text at another index")
            assertEquals("{...}", literal(v, mode, NAMES.indexOf("0")), "a number")
            assertEquals("{Aa: true, BB: 'ECB'}", literal(v, NAMES.size + 1, NAMES.size + 2), "the same hash code")
        }
    }

    @Test
    fun `an object literal keeps 64 fields and says that there are more`() {
        fun literal(version: Int, count: Int) = told(version) {
            strings = NAMES + (0 until count).map { "f%02d".format(it) }
            shapes = listOf(0 to count)
            keys = byteArrayOf(0xd0.toByte(), count.toByte()) +
                ByteArray(2 * count) { if (it % 2 == 0) (NAMES.size + it / 2).toByte() else 0 }
            values = byteArrayOf(0x90.toByte(), count.toByte())
            ins("NewObjectWithBuffer", 1, 0, 0)
            tell(1)
            ret()
        }.single()
        val all = (0 until 64).joinToString { "f%02d: true".format(it) }
        for (v in listOf(98, 99)) {
            assertEquals("{$all}", literal(v, 64))
            assertEquals("{$all, ...}", literal(v, 65))
        }
    }

    @Test
    fun `the result of a call in a loop is that of the last round`() = each { v ->
        // Round n is told the result of round n - 1, and keeps that of round n - 2 in register 2.
        val read = code(v) {
            param(5, 1)
            ins("LoadConstNull", 1)
            ins("LoadConstNull", 2)
            label("loop")
            ins("Mov", 2, 1)
            ins("Call1", 1, 5, 5)
            tell(2)
            tell(1)
            jump("JmpTrue", "loop", 5)
            ret()
        }
        val calls = read.calls(read.facts(0))
        assertEquals(listOf("p1(p1)", "p9(undefined, ?)", "p9(undefined, result(p1))"), calls)
    }

    @Test
    fun `an environment made again in a loop has nothing of the older one`() = each { v ->
        assertEquals(listOf("?", "'ECB'"), told(v) {
            param(5, 1)
            ins("LoadConstNull", 2)
            label("loop")
            if (v == 96) ins("CreateEnvironment", 1) else ins("CreateFunctionEnvironment", 1, 1)
            text(3, "ECB")
            ins("StoreToEnvironment", 1, 0, 3)
            ins("Mov", 6, 2)
            ins("LoadFromEnvironment", 4, 6, 0)
            ins("Mov", 2, 1)
            tell(4)
            ins("LoadFromEnvironment", 4, 1, 0)
            tell(4)
            jump("JmpTrueLong", "loop", 5)
            ret()
        })
    }

    @Test
    fun `a closure that is never passed on can still change what it captured`() = each { v ->
        fun captured(use: Code.() -> Unit) = told(v) {
            if (v == 96) ins("CreateEnvironment", 1) else ins("CreateFunctionEnvironment", 1, 1)
            text(2, "ECB")
            ins("StoreToEnvironment", 1, 0, 2)
            ins("LoadConstUndefined", 7)
            use()
            ins("LoadFromEnvironment", 4, 1, 0)
            tell(4)
            ret()
        }.single()
        assertEquals("'ECB'", captured { }, "without a closure")
        // Only undefined is passed: neither the closure nor the object that holds it leaves the function. The name of the
        // variable is left, not what was put there.
        assertEquals("own[0]", captured {
            ins("CreateClosure", 3, 1, 0)
            ins("Call1", 5, 3, 7)
        })
        assertEquals("own[0]", captured {
            ins("CreateClosure", 3, 1, 0)
            ins("NewObject", 6)
            put(6, "a", 3)
            get(5, 6, "a")
            ins("Call1", 5, 5, 7)
        })
    }

    @Test
    fun `what an older object of a loop holds can be changed through it`() = each { v ->
        // From the second round on, register 2 is the object of the round before, which has no name any more.
        assertEquals(listOf("{...}"), told(v) {
            options(1)
            param(5, 1)
            // A register with nothing in it would make the object escape where the rounds meet.
            for (register in 2L..4L) ins("LoadConstNull", register)
            label("loop")
            ins("Mov", 2, 4)
            ins("NewObject", 3)
            put(3, "a", 1)
            ins("Mov", 4, 3)
            get(6, 2, "a")
            text(7, "CBC")
            put(6, "mode", 7)
            jump("JmpTrue", "loop", 5)
            tell(1)
            ret()
        })
    }

    @Test
    fun `a field that nobody set is a path, for it can come from the prototype`() = each { v ->
        // The object of the path is not in the snapshot, so its contents are not printed.
        assertEquals(listOf("deeper.size"), told(v) {
            options(1)
            get(2, 1, "size")
            tell(2)
            ret()
        })
    }

    @Test
    fun `throwTypeError ends the way`() = each { v ->
        val number = if (v == 96) 42L else 44L
        fun after(builtin: Long) = told(v) {
            ins("CallBuiltin", 1, builtin, 1)
            tell(2)
            ret()
        }.size
        assertEquals(0, after(number))
        assertEquals(1, after(number - 1))
    }

    @Test
    fun `a generator gets its registers back`() {
        // f(1.5) after `yield`, f being the second parameter: `StartGenerator` restores the frame. It is written three times: next, return and throw.
        val read = HbcRender(HbcFile.read(HermesFiles.binary(96, "switch")))
        assertEquals(List(3) { "p2(undefined, 1.5)" }, read.calls("?anon_0_values"))
    }

    @Test
    fun `SelectObject gives an object only if that is certain`() = each { v ->
        assertEquals(listOf("{mode: 'ECB'}", "new result(p1)", "?"), told(v) {
            param(1, 1)
            options(2)
            ins("SelectObject", 3, 1, 2)
            tell(3)
            ins("Construct", 2, 1, 1)
            ins("SelectObject", 3, 1, 2)
            tell(3)
            ins("SelectObject", 3, 1, 1)
            tell(3)
            ret()
        })
    }

    @Test
    fun `a body is read once for each frame size and exception table`() = each { v ->
        val code = Code(v)
        code.ins("LoadConstUndefined", 0)
        code.label("next")
        code.param(1, 1)
        code.ins("Ret", 1)
        val plain = code.fn()
        code.handlers = listOf(Triple("next", "end", "next"))
        val handled = code.fn()
        fun Fn.again(registers: Int) =
            Fn(code = this.code, registers = registers, handlers = handlers, large = large, at = 0)
        val file = code.image(plain, plain.again(FRAME), plain.again(FRAME + 1), handled.again(FRAME), handled.again(FRAME))
        val read = HbcRender(file)
        assertEquals(listOf<HbcCodeError?>(null, null, null, null, null), read.checked.errors)
        assertEquals(listOf(listOf(0, 1), listOf(2), listOf(3, 4)), read.results.map { it.functions })
        for (function in 0..4) assertEquals(listOf("p1"), read.returns(read.facts(function)))
    }

    @Test
    fun `empty functions have no facts and no error`() = each { v ->
        val code = Code(v)
        code.param(1, 1)
        code.ins("Ret", 1)
        val read = HbcRender(code.image(Fn(size = 0), code.fn(), Fn(size = 0, registers = 9)))
        assertEquals(listOf<HbcCodeError?>(null, null, null), read.checked.errors)
        assertEquals(listOf(listOf(1), listOf(0, 2)), read.results.map { it.functions })
        assertEquals(listOf(listOf("p1"), emptyList()), read.results.map { read.returns(it.facts) })
        assertTrue(read.results.all { it.error == null })
        // Nothing is left for the file, and they need nothing.
        assertEquals(listOf(HbcFlowError.FILE_LIMIT, null), HbcRender(read.file, fileSteps = 1).results.map { it.error })
        assertEquals(listOf(listOf(0)), HbcRender(Code(v).image(Fn(size = 0))).results.map { it.functions })
    }

    @Test
    fun `a call that ends the body has its facts, also in a handler`() {
        for (v in listOf(98, 99)) {
            assertEquals(listOf("'ECB'", "'CBC'"), told(v) {
                handlers = listOf(Triple("start", "end", "caught"))
                text(3, "ECB")
                label("start")
                tell(3)
                label("end")
                ret()
                label("caught")
                text(3, "CBC")
                tell(3)
            })
        }
    }

    @Test
    fun `turning a key into a name can run code that changes escaped objects`() = each { v ->
        fun after(key: Code.() -> Unit) = told(v) {
            param(5, 1)
            ins("GetParentEnvironment".takeIf { v != 96 } ?: "GetEnvironment", 6, 0)
            options(2)
            ins("StoreToEnvironment", 6, 0, 2)
            ins("NewObject", 3)
            key()
            ins(if (v == 96) "PutByVal" else "PutByValLoose", 3, 7, 5)
            tell(2)
            ret()
        }
        // `o[k] = p1`: with an object as `k` its `toString` runs, which can reach the options through the variable.
        assertEquals(listOf("{...}"), after { param(7, 2) })
        assertEquals(listOf("{mode: 'ECB'}"), after { text(7, "a") })
        assertEquals(listOf("{mode: 'ECB'}"), after { ins("LoadConstNull", 7) })
    }

    @Test
    fun `a function over a limit has a reason and no facts`() = each { v ->
        val code = Code(v)
        repeat(100) { code.tell(1) }
        code.ret()
        val small = Code(v).also { it.ret() }.fn()
        val file = code.image(code.fn(), small)
        val whole = HbcRender(file).results
        assertEquals(100, whole[0].facts.count { it is HbcFact.Call })

        val function = HbcRender(file, functionSteps = whole[0].steps - 1).results
        assertEquals(listOf(HbcFlowError.FUNCTION_LIMIT, null), function.map { it.error })
        assertEquals(listOf(0, 1), function.map { it.facts.size })
        assertEquals(null, HbcRender(file, functionSteps = whole[0].steps).results[0].error)
        // Fewer steps than instructions.
        assertEquals(listOf(HbcFlowError.FUNCTION_LIMIT, null), HbcRender(file, functionSteps = 200).results.map { it.error })

        // A function that is stopped has used its limit, however far over it the last step went.
        val least = whole[1].steps
        assertEquals(
            listOf(HbcFlowError.FUNCTION_LIMIT, null),
            HbcRender(file, functionSteps = least, fileSteps = 2 * least).results.map { it.error },
        )

        val total = HbcRender(file, fileSteps = whole[0].steps - 1).results
        assertEquals(listOf(HbcFlowError.FILE_LIMIT, HbcFlowError.FILE_LIMIT), total.map { it.error })
        assertTrue(total.all { it.facts.isEmpty() })
    }

    /**
     * The steps of a function without branches: its instructions, its registers, the state before it (the registers
     * again), and two runs of the one block: 16, its instructions and a copy of the registers.
     */
    private fun straight(instructions: Int, registers: Int) = 3L * instructions + 4L * registers + 2 * 16

    private fun Code.steps(registers: Int = FRAME): Long = HbcRender(image(fn(registers))).results.single().also { assertEquals(null, it.error) }.steps

    @Test
    fun `a literal with a key that is there twice is looked at once`() {
        for (v in listOf(98, 99)) {
            val code = Code(v)
            code.shapes = listOf(0 to 100)
            val mode = NAMES.indexOf("mode").toByte()
            // 100 short strings, all of them `mode`; 100 times true.
            code.keys = byteArrayOf(0xd0.toByte(), 100) + ByteArray(200) { if (it % 2 == 0) mode else 0 }
            code.values = byteArrayOf(0x90.toByte(), 100)
            code.ins("NewObjectWithBuffer", 1, 0, 0)
            code.ins("LoadConstUndefined", 2)
            repeat(50) { code.ins("PutOwnBySlotIdx", 1, 2, 0) }
            code.ret()
            // 200 literals are decoded, 100 keys looked at, and `mode` is read as 1 and its 4 letters.
            assertEquals(straight(53, 3) + 200 + 100 + 5, code.steps())
        }
    }

    @Test
    fun `a name that is too long is looked at once`() = each { v ->
        val code = Code(v)
        code.strings = NAMES + "x".repeat(1025)
        code.param(1, 1)
        repeat(50) { code.ins("GetById", 2, 1, 0, NAMES.size.toLong()) }
        code.ret()
        // Each of the 50 reads gives one value, in each of the two runs.
        assertEquals(straight(52, 3) + 1 + 2 * 50, code.steps())
    }

    @Test
    fun `a literal that turns out to be bad costs what was decoded of it`() = each { v ->
        val code = Code(v)
        // 999 times true, then a string that the file does not have.
        code.values = byteArrayOf(0x93.toByte(), 0xe7.toByte(), 0x51, 0xff.toByte(), 0xff.toByte())
        repeat(3) { code.ins("NewArrayWithBuffer", 1, 1000, 1000, 0) }
        code.ret()
        // Each is decoded once. In each run the second and the third replace no object: they are other instructions.
        assertEquals(straight(4, 2) + 3 * 1000, code.steps())
    }

    @Test
    fun `eval costs all registers and objects that it can reach`() = each { v ->
        val code = Code(v)
        code.ins("LoadConstUndefined", 100)
        repeat(10) { code.ins("DirectEval", 1, 2, 0) }
        code.ret()
        // Each run of an eval looks at the registers, and then lets the value of each escape.
        assertEquals(straight(12, 101) + 2 * 10 * 2 * 101, code.steps(registers = 101))
    }

    @Test
    fun `a block costs more than the jump in it`() = each { v ->
        val code = Code(v)
        val next = code.asm.ins("Jmp", 0).size.toLong()
        repeat(1000) { code.ins("Jmp", next) }
        code.ret()
        // The instructions and the register; the register again for the way into each of 1001 blocks; two runs of each.
        assertEquals(1001 + 1 + 1001 + 2L * 1001 * (16 + 1 + 1), code.steps())
    }

    @Test
    fun `reading an unknown key costs every value of every field it can give`() = each { v ->
        fun code(reads: Int) = Code(v).apply {
            sixteen()
            // Register 1 is one of 16 objects, each with that in 64 fields.
            for (number in 0..15) {
                ins("NewObject", 3)
                for (i in 0L..63L) ins(if (v == 96) "PutOwnByIndex" else "DefineOwnByIndex", 3, 2, i)
                if (number > 0) jump("JmpTrue", "object$number", 5)
                ins("Mov", 1, 3)
                label("object$number")
            }
            repeat(reads) { ins("GetByVal", 4, 1, 5) }
            ret()
        }
        val values = 16 * 64 * 16
        // In each of the two runs also what each of the 16 objects gives: one value that is not known.
        // The run for the facts also reports the 16 objects as lost, each with a copy of all it holds.
        val lost = 16 + 16 + values
        assertEquals(10L * (3 + 2 * (16 + values) + lost), code(20).steps() - code(10).steps())
        val hostile = code(1000)
        val stopped = HbcRender(hostile.image(hostile.fn())).results.single()
        assertEquals(HbcFlowError.FUNCTION_LIMIT, stopped.error)
        // It stops at the first value over the limit.
        assertTrue(stopped.steps in 4_000_001L..4_000_016L, "${stopped.steps}")
    }

    /** Puts one of the 16 numbers from 0 to 15 into register 2; register 5 is parameter 1. */
    private fun Code.sixteen() {
        param(5, 1)
        ins("LoadConstUInt8", 2, 0)
        for (number in 1L..15L) {
            jump("JmpTrue", "number$number", 5)
            ins("LoadConstUInt8", 2, number)
            label("number$number")
        }
    }

    @Test
    fun `a call in a loop costs every value of every field and register`() = each { v ->
        fun code(calls: Int) = Code(v).apply {
            sixteen()
            // Registers 6 to 21 hold 16 objects, each with the 16 numbers in 64 fields.
            for (made in 6L..21L) {
                ins("NewObject", made)
                for (i in 0L..63L) ins(if (v == 96) "PutOwnByIndex" else "DefineOwnByIndex", made, 2, i)
            }
            label("loop")
            repeat(calls) { ins("Call1", 4, 5, 5) }
            jump("JmpTrueLong", "loop", 5)
            ret()
        }
        // A call is an instruction and has one argument. Its result has a new name, so it looks at 22 registers, of which
        // one holds 16 values, and at 16 objects.
        val call = 1 + 1 + (21 + 16) + 16 * (1 + 64 * 16)
        assertEquals(16_439, call)
        // The instruction is counted once more, and the loop runs twice: to the fixpoint and for the facts.
        assertEquals(10L * (1 + 2 * call), code(20).steps() - code(10).steps())
        val hostile = code(200)
        val stopped = HbcRender(hostile.image(hostile.fn())).results.single()
        assertEquals(HbcFlowError.FUNCTION_LIMIT, stopped.error)
        // It stops at the first object over the limit.
        assertTrue(stopped.steps in 4_000_001L..4_001_025L, "${stopped.steps}")
    }

    @Test
    fun `a call in a loop costs every name of a path`() = each { v ->
        fun code(calls: Int) = Code(v).apply {
            param(1, 1)
            get(2, 1, "a")
            get(2, 2, "mode")
            label("loop")
            repeat(calls) { ins("Call1", 3, 1, 1) }
            jump("JmpTrueLong", "loop", 1)
            ret()
        }
        // The instruction, its argument, and the registers: three values and `p1.a.mode`, a value and two names.
        val call = 1 + 1 + 3 + 3
        assertEquals(10L * (1 + 2 * call), code(20).steps() - code(10).steps())
    }

    @Test
    fun `reading from a set costs every value of every member`() = each { v ->
        fun code(reads: Int) = Code(v).apply {
            sixteen()
            // Registers 6 to 21 hold 16 objects with the 16 numbers in the field `a`; register 3 is one of the objects.
            for (made in 6L..21L) {
                ins("NewObject", made)
                put(made, "a", 2)
            }
            ins("Mov", 3, 6)
            for (made in 7L..21L) {
                jump("JmpTrue", "object$made", 5)
                ins("Mov", 3, made)
                label("object$made")
            }
            repeat(reads) { get(4, 3, "a") }
            ret()
        }
        // The instruction, and in each of the two runs of the block the instruction and 16 values of 16 objects.
        assertEquals(10L * (1 + 2 * (1 + 16 * 16)), code(20).steps() - code(10).steps())
    }

    @Test
    fun `a way into a block costs every value of the registers`() = each { v ->
        fun code(jumps: Int) = Code(v).apply {
            sixteen()
            val next = asm.ins("Jmp", 0).size.toLong()
            repeat(jumps) { ins("Jmp", next) }
            ret()
        }
        // The instruction, the way in with 6 registers, of which one holds 16 values, and two runs of the block.
        assertEquals(10L * (1 + (5 + 16) + 2 * (16 + 6 + 1)), code(20).steps() - code(10).steps())
    }

    @Test
    fun `each level on the way to an outer environment is a step`() {
        // In 96 there is no way from an environment made here to its parent.
        for (v in listOf(98, 99)) {
            val code = Code(v)
            code.ins("CreateFunctionEnvironment", 1, 1)
            repeat(99) { code.ins("CreateEnvironment", 1, 1, 1) }
            repeat(50) { code.ins("GetEnvironment", 2, 1, 99) }
            code.ret()
            assertEquals(straight(151, 3) + 2 * 50 * 99, code.steps())
        }
    }

    @Test
    fun `a body with too many instructions is not held, and the next function is read`() = each { v ->
        val long = Code(v)
        repeat(9) { long.param(1, 1) }
        long.ret()
        val short = Code(v).also { it.ret() }.fn()
        val file = long.image(long.fn(), short)
        assertEquals(listOf(null, null), HbcRender(file, functionInstructions = 10).results.map { it.error })
        // Also with few steps left for the file: these are not used up.
        val cut = HbcRender(file, fileSteps = 1000, functionInstructions = 9).results
        assertEquals(listOf(HbcFlowError.FUNCTION_LIMIT, null), cut.map { it.error })
    }

    @Test
    fun `text of the file is never printed`() {
        for (version in HermesFiles.VERSIONS) for (name in listOf("crypto", "libs", "values", "metro")) {
            val read = HbcRender(HbcFile.read(HermesFiles.binary(version, name)))
            val printed = read.results.flatMap { it.facts }.joinToString("\n")
            assertTrue(printed.length > 1000)
            for (word in listOf("ECB", "CBC", "CryptoJS", "mode", "forge", "test-key", "encrypt")) {
                assertFalse(word in printed, "$version/$name $word")
            }
        }
    }

    private companion object {
        const val FRAME = 30
        val NAMES = listOf("global", "mode", "size", "ECB", "CBC", "a", "0", "length", "__proto__")
    }
}
