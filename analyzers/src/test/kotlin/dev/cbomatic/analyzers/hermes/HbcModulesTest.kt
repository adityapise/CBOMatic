package dev.cbomatic.analyzers.hermes

import dev.cbomatic.analyzers.material.HermesFiles
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The module graph of what `hermesc` makes of our JavaScript. Every expected value is worked out by hand from the source
 * in `hbc/src`: `2.default.key` is what reading `default` and `key` from the exports of module 2 gives.
 */
class HbcModulesTest {
    private class Binary(val version: Int, val optimised: Boolean, name: String) {
        val where = "$version/$name${if (optimised) "" else "-O0"}"
        val read = HbcRender(HbcFile.read(HermesFiles.binary(version, if (optimised) name else "$name-O0")))
        val modules = HbcModules.read(read.file)

        /** The function that is written to property [export], anywhere. */
        fun function(export: String): Int = read.results.flatMap { it.facts }.filterIsInstance<HbcFact.PropertyWrite>()
            .filter { (it.key as? HbcKey.Name)?.text == export }.firstNotNullOf { (it.value as? HbcValue.Closure)?.function }

        fun origin(function: Int, value: HbcValue, used: Boolean = false): String =
            when (val origin = modules.origin(function, value, used)) {
                is HbcOrigin.Unknown -> "?${origin.reason}"
                is HbcOrigin.Known -> origin.values.map { value ->
                    "${value.module}" + value.names.joinToString("") { if (it is HbcKey.Name) ".${it.text}" else "[$it]" }
                }.sorted().joinToString(" | ")
            }

        fun calls(function: Int): List<HbcFact.Call> = read.facts(function).filterIsInstance<HbcFact.Call>()

        /** Where the callee of the last call of the function exported as [export] comes from. */
        fun check(export: String, expected: String) {
            val function = function(export)
            assertEquals(expected, origin(function, calls(function).last().callee, used = true), "$where $export")
        }
    }

    private fun each(name: String, check: Binary.() -> Unit) {
        for (version in HermesFiles.VERSIONS) for (optimised in listOf(true, false)) Binary(version, optimised, name).check()
    }

    @Test
    fun `metro - the library and the configuration come from their modules`() = each("metro") {
        assertEquals(listOf(0, 1, 2), modules.modules, where)
        check("seal", "1.AES.encrypt")
        val seal = function("seal")
        assertEquals(0, modules.owner(seal), where)
        assertNull(modules.owner(read.file.globalFunction), where)
        assertEquals("2.key", origin(seal, calls(seal).single().arguments!![2]), where)
        val names = modules.strings(0).map { read.file.strings[it].text() }
        assertTrue(names.containsAll(listOf("AES", "encrypt", "key", "mode", "ECB", "seal")), "$where $names")
        assertTrue("test-key-not-a-secret" in modules.strings(2).map { read.file.strings[it].text() }, where)
    }

    @Test
    fun `interop - every form but the namespace helper is found`() = each("interop") {
        check("viaDefault", "1.AES.encrypt")
        check("viaImportAll", "1.AES.encrypt")
        check("inline", "1.AES.encrypt")
        // `require` itself comes from no module.
        val lazy = function("inline")
        assertEquals("?NOT_A_MODULE", origin(lazy, calls(lazy).first().callee, used = true), where)
        // Not read yet: `_interopRequireWildcard` copies the properties in a loop.
        check("viaWildcard", "?CALL_RESULT")
        val names = modules.strings(1).map { read.file.strings[it].text() }
        assertTrue(names.containsAll(listOf("CryptoJS", "Salted__", "EvpKDF")), "$where $names")
    }

    @Test
    fun `metro2 - a shared helper, a lazy require, re-exports and a constant number`() = each("metro2") {
        assertEquals(listOf(0, 1, 2, 3, 4, 5), modules.modules, where)
        // Module 2 sets __esModule, so `.default` is its export; module 4 does not, so it is the module.
        check("seal", "2.default.encrypt")
        check("plain", "4.forge.start")
        check("late", "4.forge.start")
        check("other", "4.make")
        check("fixed", "4.forge.start")
    }

    @Test
    fun `metrotraps - every answer is right or unknown`() = each("metrotraps") {
        assertEquals(listOf(1, 2, 3, 4, 5, 6, 10, 11, 30, 31, 32), modules.modules, where)
        for ((name, module) in listOf("same1" to 1, "same2" to 2)) {
            val function = read.file.functions.single { read.name(it.index) == name }.index
            assertEquals(module, modules.owner(function), "$where $name")
            assertEquals("${module + 9}.run", origin(function, calls(function).single().callee, used = true), "$where $name")
        }
        check("twice", "?SEVERAL_WRITES")
        check("defined", "?UNKNOWN_MODULE")
        check("changed", "?UNKNOWN_INDEX")
        check("outside", "?UNKNOWN_INDEX")
        // With -O the helper is put inline.
        check("fake", if (optimised) "?NOT_A_MODULE" else "?CALL_RESULT")
        check("circle", "?CIRCLE")
    }

    @Test
    fun `metroinline - a function that the compiler put into itself spoils no module`() {
        for (version in HermesFiles.VERSIONS) Binary(version, optimised = true, "metroinline").apply {
            val origins = read.file.functions.flatMap { f -> calls(f.index).map { origin(f.index, it.callee, used = true) } }
            // 98 and 99 have the callback twice: in `walk`, and in itself with the call put inline.
            assertEquals(setOf("0.run"), origins.filter { it.startsWith("0") }.toSet(), "$where $origins")
            check("lazy", "0.run")
            val counts = modules.counts!!
            assertEquals(1 to 1, counts.directCalls to counts.directResolved, where)
            assertEquals(1 to 1, counts.nestedCalls to counts.nestedResolved, where)
            assertEquals(0, counts.requireReasons.size, where)
            assertEquals(null, counts.calleeReasons[HbcOriginReason.UNKNOWN_SCOPE], "$where $counts")
        }
    }

    @Test
    fun `the counts of the test sources`() {
        for (name in listOf("metro", "interop", "metro2", "metrotraps")) each(name) {
            val counts = modules.counts!!
            println("HbcModulesTest $where $counts")
            val requires = counts.directCalls + counts.nestedCalls
            assertEquals(requires, counts.directResolved + counts.nestedResolved + counts.requireReasons.values.sum(), where)
            assertEquals(counts.otherCalls, counts.otherResolved + counts.calleeReasons.values.sum(), where)
        }
    }

    @Test
    fun `two runs are equal, and a file without modules has none`() {
        for (version in HermesFiles.VERSIONS) for (name in HermesFiles.small(version)) {
            val file = HbcFile.read(HermesFiles.binary(version, name))
            val (first, second) = List(2) { HbcModules.read(file) }
            assertNull(first.error, "$version/$name")
            assertEquals(first.counts, second.counts, "$version/$name")
            assertEquals(first.modules, second.modules, "$version/$name")
            if (!name.startsWith("metro") && !name.startsWith("interop")) assertEquals(emptyList(), first.modules, "$version/$name")
        }
    }

    /** A global function with one call of `name(function (...) {}, id, [])` for each of [defines]; null: an unknown number. */
    private fun bundle(
        version: Int,
        defines: List<Pair<String, Int?>>,
        shared: ByteArray? = null,
        factory: (Int) -> Int = { it + 1 },
    ): HbcFile {
        val asm = HbcAssembler(version)
        val names = listOf("global") + defines.map { it.first }.distinct()
        val code = java.io.ByteArrayOutputStream()
        fun ins(name: String, vararg operands: Long) = code.writeBytes(asm.ins(name, *operands))
        defines.forEachIndexed { i, (name, id) ->
            ins("GetGlobalObject", 1)
            ins("TryGetById", 2, 1, 0, names.indexOf(name).toLong())
            ins("LoadConstUndefined", 3)
            ins("CreateClosure", 4, 3, factory(i).toLong())
            if (id == null) ins("LoadParam", 5, 1) else ins("LoadConstInt", 5, id.toLong())
            ins("NewArray", 6, 0)
            ins("Call4", 0, 2, 3, 4, 5, 6)
        }
        ins("Ret", 0)
        // With [shared] all have that one body.
        val factories = List(defines.indices.maxOf(factory)) {
            if (shared == null) HbcImage.Fn(code = asm.ins("Ret", 0), parameters = 8)
            else HbcImage.Fn(code = shared, parameters = 8, registers = 20, at = code.size())
        }
        val image = asm.image(HbcImage.Fn(code = code.toByteArray(), registers = 20, large = true), *factories.toTypedArray())
        image.strings = names.map { HbcImage.Str(it) }
        image.capacity = 200_000 + 2 * code.size()
        return HbcFile.read(image.build())
    }

    @Test
    fun `a prefix is allowed, and two of them, or an unknown number, make every module unknown`() {
        for (version in HermesFiles.VERSIONS) {
            fun modules(vararg defines: Pair<String, Int?>) = HbcModules.read(bundle(version, defines.toList()))
            assertEquals(listOf(3, 7), modules("app__d" to 7, "app__d" to 3).modules, "$version")
            assertEquals(listOf(3), modules("__d" to 7, "__d" to 3, "__d" to 7, "__d" to 7).modules, "$version")
            assertEquals(emptyList(), modules("__define" to 7).modules, "$version")
            for (bad in listOf(modules("a__d" to 1, "b__d" to 2), modules("__d" to 1, "__d" to null))) {
                assertEquals(HbcOriginReason.UNKNOWN_MODULE, bad.error, "$version")
                assertEquals(emptyList(), bad.modules, "$version")
                assertEquals(HbcOrigin.Unknown(HbcOriginReason.UNKNOWN_MODULE), bad.origin(0, HbcValue.Global), "$version")
            }
        }
    }

    @Test
    fun `a hundred thousand modules with one function are all unknown`() {
        for (version in HermesFiles.VERSIONS) {
            val file = bundle(version, List(100_000) { "__d" to it }) { 1 }
            val modules = HbcModules.read(file, HbcDataflow(file, functionSteps = 200_000_000))
            assertEquals(100_000 to 0, modules.counts!!.unknownModules to modules.counts!!.modules, "$version")
            // The function of 0 is over the limit of the dataflow: nothing is known of any module.
            assertEquals(HbcOriginReason.UNKNOWN_SCOPE, HbcModules.read(file, HbcDataflow(file, functionSteps = 1000)).error, "$version")
        }
    }

    @Test
    fun `over the limit of steps every answer is the limit`() {
        for (version in HermesFiles.VERSIONS) {
            val file = HbcFile.read(HermesFiles.binary(version, "metro2"))
            for (steps in listOf(0L, 10L, 100L, 500L, 1000L)) {
                val modules = HbcModules.read(file, steps = steps)
                assertEquals(HbcOriginReason.LIMIT, modules.error, "$version $steps")
                assertNull(modules.counts, "$version $steps")
                assertNull(modules.owner(1), "$version $steps")
                assertEquals(HbcOrigin.Unknown(HbcOriginReason.LIMIT), modules.origin(1, HbcValue.Param(2)), "$version $steps")
            }
        }
    }

    /** The function of a module, written by hand. Registers from 10 on are free for the test. */
    private class Factory(private val version: Int, private val names: MutableList<String>) {
        private val asm = HbcAssembler(version)
        val code = java.io.ByteArrayOutputStream()

        fun ins(name: String, vararg operands: Long) = code.writeBytes(asm.ins(name, *operands))

        private fun name(text: String): Long {
            if (text !in names) names += text
            return names.indexOf(text).toLong()
        }

        fun get(to: Long, from: Long, name: String) = ins("GetById", to, from, 0, name(name))

        /** `parameter.name = register` */
        fun put(parameter: Long, name: String, register: Long) {
            ins("LoadParam", 1, parameter)
            ins(if (version == 96) "PutById" else "PutByIdLoose", 1, register, 0, name(name))
        }

        /** `register = loader(dependencyMap[index])` */
        fun load(register: Long, index: Long, loader: Long = 2) {
            ins("LoadParam", 1, 7)
            ins("LoadConstUInt8", 2, index)
            ins("GetByVal", 3, 1, 2)
            ins("LoadParam", 4, loader)
            ins("LoadConstUndefined", 5)
            ins("Call2", register, 4, 5, 3)
        }

        /** `f(parameter)`, where `f` is a global function. */
        fun give(parameter: Long) {
            ins("GetGlobalObject", 1)
            get(2, 1, "f")
            ins("LoadParam", 3, parameter)
            ins("LoadConstUndefined", 4)
            ins("Call2", 1, 2, 4, 3)
        }

        /** `f(register)` */
        fun hand(register: Long) {
            ins("GetGlobalObject", 1)
            get(2, 1, "f")
            ins("LoadConstUndefined", 4)
            ins("Call2", 1, 2, 4, register)
        }

        /** `register.name = true` */
        fun set(register: Long, name: String) {
            ins("LoadConstTrue", 1)
            ins(if (version == 96) "PutById" else "PutByIdLoose", register, 1, 0, name(name))
        }

        /** `register.name = value` */
        fun set(register: Long, name: String, value: Long) =
            ins(if (version == 96) "PutById" else "PutByIdLoose", register, value, 0, name(name))

        /** `register[something] = true` */
        fun setAny(register: Long) {
            ins("LoadParam", 2, 1)
            ins("LoadConstTrue", 1)
            ins(if (version == 96) "PutByVal" else "PutByValLoose", register, 2, 1)
        }

        /** `register = module.exports` */
        fun moduleExports(register: Long) {
            ins("LoadParam", 1, 5)
            get(register, 1, "exports")
        }

        /** `register = global ? parameter : {}` */
        fun either(register: Long, parameter: Long) {
            ins("LoadParam", register, parameter)
            ins("LoadParam", 1, 1)
            val other = asm.ins("NewObject", register)
            ins("JmpTrue", (asm.ins("JmpTrue", 0, 1).size + other.size).toLong(), 1)
            code.writeBytes(other)
        }

        /** The function has variables of its own, and function [child] is made among them. Register 20 is their scope. */
        fun variables(child: Long) {
            if (version == 96) ins("CreateEnvironment", 20) else ins("CreateFunctionEnvironment", 20, 250)
            ins("CreateClosure", 19, 20, child)
        }

        /** Register 20 is the scope this function was made in. */
        fun outer() = ins(if (version == 96) "GetEnvironment" else "GetParentEnvironment", 20, 0)

        fun read(register: Long, variable: Int) = ins("LoadFromEnvironment", register, 20, variable.toLong())

        fun store(variable: Int, register: Long) = ins("StoreToEnvironment", 20, variable.toLong(), register)

        /** `register.name()` */
        fun call(register: Long, name: String) {
            get(6, register, name)
            ins("Call2", 7, 6, register, register)
        }
    }

    /**
     * Modules 1, 2, ... with these functions, where `dependencyMap[i]` is module i + 1: what the last call of 1 calls. [inner] is one
     * more function, behind the modules.
     */
    private fun called(version: Int, vararg modules: Factory.() -> Unit, inner: (Factory.() -> Unit)? = null): String {
        val names = mutableListOf("global", "__d")
        val asm = HbcAssembler(version)
        val put = HbcOpcodes.of(version).map { it.name }.first { it == "PutOwnByIndex" || it == "DefineOwnByIndex" }
        val factories = (modules.toList() + listOfNotNull(inner)).map { Factory(version, names).apply(it).apply { ins("Ret", 0) }.code.toByteArray() }
        val global = Factory(version, names).apply {
            for (module in 1L..modules.size) {
                ins("GetGlobalObject", 1)
                ins("TryGetById", 2, 1, 0, 1)
                ins("LoadConstUndefined", 3)
                ins("CreateClosure", 4, 3, module)
                ins("NewArray", 6, modules.size.toLong())
                for (i in 0L until modules.size) {
                    ins("LoadConstInt", 5, i + 1)
                    ins(put, 6, 5, i)
                }
                ins("LoadConstInt", 5, module)
                ins("Call4", 0, 2, 3, 4, 5, 6)
            }
            ins("Ret", 0)
        }.code.toByteArray()
        val bodies = factories.map { HbcImage.Fn(code = it, registers = 40, parameters = 8) }
        val image = asm.image(HbcImage.Fn(code = global, registers = 20), *bodies.toTypedArray())
        image.strings = names.map { HbcImage.Str(it) }
        val file = HbcFile.read(image.build())
        val read = HbcRender(file)
        assertTrue(read.checked.errors.all { it == null }, "$version ${read.checked.errors}")
        val origin = HbcModules.read(file).origin(1, read.facts(1).filterIsInstance<HbcFact.Call>().last().callee, used = true)
        if (origin is HbcOrigin.Unknown) return "?${origin.reason}"
        return (origin as HbcOrigin.Known).values.map { value ->
            "${value.module}" + value.names.joinToString("") { ".${(it as HbcKey.Name).text}" }
        }.sorted().joinToString(" | ")
    }

    @Test
    fun `an export is followed only if nothing else can have changed it`() {
        for (version in HermesFiles.VERSIONS) {
            // Module 1: require(dependencyMap[1]).a(). Module 2: exports.a = require(dependencyMap[2]).b.
            val user: Factory.() -> Unit = { load(10, 1); call(10, "a") }
            val export: Factory.() -> Unit = { load(10, 2); get(11, 10, "b"); put(6, "a", 11) }
            fun check(expected: String, reason: String, vararg others: Factory.() -> Unit) =
                assertEquals(expected, called(version, user, *others), "$version $reason")
            check("3.b", "one write", export, {})
            check("2.a", "exports is given to a function", { export(); give(6) }, {})
            check("2.a", "module is given to a function", { export(); give(5) }, {})
            check("2.a", "a second write", { export(); ins("LoadConstTrue", 12); put(6, "a", 12) }, {})
            check("2.a", "a write of another module", export, { load(10, 1); ins("LoadConstTrue", 11); ins(if (version == 96) "PutById" else "PutByIdLoose", 10, 11, 0, 2) })
            check("2.a", "exports is not the module's any more", { export(); ins("LoadConstTrue", 12); put(5, "exports", 12) }, {})
            check("3.a", "module.exports is module 3", { load(10, 2); put(5, "exports", 10) }, {})
            check("2.a", "module.exports is written twice", { load(10, 2); put(5, "exports", 10); load(11, 0); put(5, "exports", 11) }, {})
            check("?CIRCLE", "module.exports in a circle", { load(10, 2); put(5, "exports", 10) }, { load(10, 1); put(5, "exports", 10) })
        }
    }

    @Test
    fun `the dependency array counts only while nothing else has it`() {
        for (version in HermesFiles.VERSIONS) {
            assertEquals("2.a", called(version, { load(10, 1); call(10, "a") }, {}), "$version")
            assertEquals("?UNKNOWN_INDEX", called(version, { give(7); load(10, 1); call(10, "a") }, {}), "$version")
            assertEquals("?UNKNOWN_INDEX", called(version, { load(10, 9); call(10, "a") }, {}), "$version")
            // Module 2 gives away an array of its own.
            assertEquals("2.a", called(version, { load(10, 1); call(10, "a") }, { give(7) }), "$version")
        }
    }

    @Test
    fun `importDefault gives the export default of an ES module, the module of others, or both`() {
        for (version in HermesFiles.VERSIONS) {
            val user: Factory.() -> Unit = { load(10, 1, loader = 3); call(10, "a") }
            val es: Factory.() -> Unit = { ins("LoadConstTrue", 10); put(6, "__esModule", 10) }
            assertEquals("2.default.a", called(version, user, es), "$version")
            assertEquals("2.a", called(version, user, {}), "$version")
            assertEquals("2.a | 2.default.a", called(version, user, { give(6) }), "$version")
            assertEquals("2.a | 2.default.a", called(version, user, { es(); ins("LoadConstTrue", 11); put(5, "exports", 11) }), "$version")
            // importAll: the same for `default`, and every other name as it is.
            assertEquals("2.a", called(version, { load(10, 1, loader = 4); call(10, "a") }, { give(6) }), "$version")
        }
    }

    @Test
    fun `an unknown property of a module that is another one counts for both`() {
        for (version in HermesFiles.VERSIONS) {
            val passOn: Factory.() -> Unit = { load(10, 2); put(5, "exports", 10) }
            val export: Factory.() -> Unit = { load(10, 3); get(11, 10, "b"); put(6, "a", 11) }
            fun use(index: Long): Factory.() -> Unit = { load(10, index); call(10, "a") }
            assertEquals("4.b", called(version, use(1), passOn, export, {}), "$version nothing is written")
            val any: Factory.() -> Unit = { passOn(); moduleExports(12); setAny(12) }
            assertEquals("2.a", called(version, use(1), any, export, {}), "$version")
            assertEquals("3.a", called(version, use(2), any, export, {}), "$version")
            val same: Factory.() -> Unit = { passOn(); moduleExports(12); set(12, "a") }
            assertEquals("2.a", called(version, use(1), same, export, {}), "$version")
            assertEquals("3.a", called(version, use(2), same, export, {}), "$version")
            // Another property says nothing of this one.
            assertEquals("4.b", called(version, use(2), { passOn(); moduleExports(12); set(12, "c") }, export, {}), "$version")
        }
    }

    @Test
    fun `what another module writes is never the answer`() {
        for (version in HermesFiles.VERSIONS) {
            // Module 2: f.a = require(3).b; module.exports = f. The write to f is not counted, f is only a function here.
            val function: Factory.() -> Unit = {
                variables(child = 6)
                load(10, 2)
                get(11, 10, "b")
                set(19, "a", 11)
                put(5, "exports", 19)
            }
            // Module 4 writes require(5).a to that property. Nobody knows whether module 4 ever runs.
            val direct: Factory.() -> Unit = { load(10, 1); load(11, 4); get(13, 11, "a"); set(10, "a", 13) }
            val passedOn: Factory.() -> Unit = {
                load(10, 1)
                put(5, "exports", 10)
                moduleExports(12)
                load(11, 4)
                get(13, 11, "a")
                set(12, "a", 13)
            }
            val use: Factory.() -> Unit = { load(10, 1); call(10, "a") }
            val answers = listOf(direct, passedOn).map { called(version, use, function, {}, it, {}, inner = {}) }
            assertEquals(listOf("2.a", "2.a"), answers, "$version")
        }
    }

    @Test
    fun `exports that a variable may hold are not trusted`() {
        for (version in HermesFiles.VERSIONS) for (parameter in listOf(6L, 5L)) {
            fun module(alias: Factory.() -> Unit): Factory.() -> Unit = {
                variables(child = 4)
                alias()
                store(0, 21)
                load(10, 2)
                get(11, 10, "b")
                put(6, "a", 11)
            }
            val user: Factory.() -> Unit = { load(10, 1); call(10, "a") }
            val inner: Factory.() -> Unit = {
                outer()
                read(21, variable = 0)
                if (parameter == 6L) set(21, "a") else set(21, "exports")
            }
            // `var t = c ? exports : {}`, and a function inside writes `t.a`.
            assertEquals("2.a", called(version, user, module { either(21, parameter) }, {}, inner = inner), "$version $parameter")
            assertEquals("2.a", called(version, user, module { ins("LoadParam", 21, parameter) }, {}, inner = inner), "$version $parameter")
            assertEquals("3.b", called(version, user, module { ins("NewObject", 21) }, {}, inner = inner), "$version $parameter")
        }
    }

    @Test
    fun `exports behind more variables than are followed end the reading`() {
        for (version in HermesFiles.VERSIONS) for ((copies, expected) in listOf(199 to "2.a", 202 to "?LIMIT")) {
            val module: Factory.() -> Unit = {
                variables(child = 4)
                ins("LoadParam", 21, 6)
                store(0, 21)
                load(10, 2)
                get(11, 10, "b")
                put(6, "a", 11)
            }
            val inner: Factory.() -> Unit = {
                outer()
                for (i in 0 until copies) {
                    read(21, variable = i)
                    store(i + 1, 21)
                }
                read(10, variable = copies)
                hand(10)
            }
            assertEquals(expected, called(version, { load(10, 1); call(10, "a") }, module, {}, inner = inner), "$version $copies")
        }
    }

    @Test
    fun `a long chain of calls does not end the reading`() {
        for (version in HermesFiles.VERSIONS) {
            // exports.c = f(1).x().x()... with 300 calls.
            val chain: Factory.() -> Unit = {
                hand(1)
                repeat(300) {
                    get(2, 1, "x")
                    ins("Call2", 1, 2, 1, 1)
                }
                ins("Mov", 10, 1)
                put(6, "c", 10)
            }
            assertEquals("2.a", called(version, { load(10, 1); call(10, "a") }, chain), "$version")
        }
    }

    @Test
    fun `sets of modules cost steps for each module`() {
        for (version in HermesFiles.VERSIONS) {
            val asm = HbcAssembler(version)
            val code = java.io.ByteArrayOutputStream()
            // A number from 0 to 15, then 50 calls of `require` with it.
            val skip = List(16) { asm.ins("LoadConstUInt8", 5, it.toLong()) }
            val jump = asm.ins("JmpTrue", 0, 6).size
            code.writeBytes(asm.ins("LoadParam", 6, 1) + asm.ins("LoadParam", 2, 2) + asm.ins("LoadConstUndefined", 3))
            for (i in skip.indices) {
                code.writeBytes(skip[i])
                val rest = (skip.size - i) * jump + skip.drop(i + 1).sumOf { it.size }
                code.writeBytes(asm.ins("JmpTrue", rest.toLong(), 6))
            }
            repeat(50) { code.writeBytes(asm.ins("Call2", 7, 2, 3, 5)) }
            code.writeBytes(asm.ins("Ret", 7))
            val file = bundle(version, List(100) { "__d" to it }, shared = code.toByteArray())
            val counts = HbcModules.read(file).counts!!
            assertEquals(5000 to 5000, counts.directCalls to counts.directResolved, "$version")
            assertEquals(HbcOriginReason.LIMIT, HbcModules.read(file, steps = 1_000_000).error, "$version")
        }
    }
}
