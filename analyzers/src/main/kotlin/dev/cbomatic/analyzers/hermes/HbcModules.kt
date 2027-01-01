package dev.cbomatic.analyzers.hermes

import java.util.EnumMap
import java.util.IdentityHashMap
import java.util.TreeMap
import java.util.TreeSet

/**
 * The modules that the Metro bundler put into a [HbcFile], and from which of them a value comes. Metro writes
 * `__d(function (global, require, importDefault, importAll, module, exports, dependencyMap) {...}, 7, [1, 2])` for
 * module 7, which calls module 2 `dependencyMap[1]` (`metro-runtime/src/polyfills/require.js`, MIT).
 *
 * A wrong module is worse than none: a value is [HbcOrigin.Unknown] unless the file has one write to each variable,
 * global and export on the way to it. Taken for granted, besides what [HbcDataflow] does:
 * - The functions `__d` and `require` are those of Metro, and `Object.defineProperty` is that of JavaScript.
 * - Nobody changes the exports, the `dependencyMap` or a global through a name that the dataflow lost, through
 *   `arguments`, or through a module that was handed on as a whole. A module that hands on its own is not trusted.
 * - A function that gives its parameter or `{default: parameter}` and names `__esModule` chooses by it as Babel's does.
 *
 * The bytes come from strangers. The work is limited by [HbcDataflow] and by the steps given to [read]; over the limit
 * [error] is set and every answer is [HbcOriginReason.LIMIT].
 */
public class HbcModules private constructor(
    private val file: HbcFile, steps: Long, kept: Long, private val allQuestionSteps: Long, private val heldBudget: Long,
) {
    /** One call of `__d`. [factory] is -1 if it is not known. */
    private class Entry(val id: Int, val factory: Int, val dependencies: HbcObject?) {
        /** The parameters of the factory are those that Metro gives it. */
        var trusted = false
        var valid = true

        /** The array may have been changed. */
        var mapLost = false
        var exports = Exports()
    }

    private class Exports {
        /** Something else than a property write may have changed them. */
        var lost = false

        /** The writes to `module.exports` and those to its properties. */
        val replaced = Writes()
        val properties = HashMap<HbcKey, Written>()

        /** Some property was written, and it is not known which. */
        var anyProperty = false
    }

    /** The first write that is not `undefined`, and how many there are. */
    private open class Writes {
        var function = -1
        var write: HbcBody.Write? = null
        var count = 0
        var startsUndefined = false

        /** One of them used the parameter `exports`, which is not the exports any more if `module.exports` is written. */
        var original = false
    }

    /** The writes to one property of the exports. */
    private class Written : Writes() {
        /** Those that did not use the parameter `exports`. */
        val passed = Writes()
    }

    /** What a value is to this class. */
    private sealed interface Atom

    private enum class Kind { REQUIRE, IMPORT_DEFAULT, IMPORT_ALL, MODULE, EXPORTS, MODULE_EXPORTS, MAP }

    /** A parameter of the function of entry [entry], or its `module.exports`. */
    private data class Native(val kind: Kind, val entry: Int) : Atom

    private data class Index(val id: Int) : Atom

    private data class Function(val function: Int) : Atom

    private data class Value(val value: HbcModuleValue) : Atom

    /** `value` if it has a true `__esModule`, else `{default: value}`; with [all] that has the other exports as well. */
    private data class Imported(val value: HbcModuleValue, val all: Boolean) : Atom

    /** One or more atoms, or a reason. */
    private class Found(val atoms: Set<Atom>, val reason: HbcOriginReason?)

    private enum class EsModule { YES, NO, UNKNOWN }

    private val budget = HbcBudget(steps)

    /** The bodies are all held at once, and a small file can make very large ones: they have a budget of their own. */
    private val keptBudget = HbcBudget(kept)
    private val size = file.functions.size
    private var bodies = Array(size) { HbcBody.UNREADABLE }

    /** [HbcBodyReader.held] of each function. */
    private var held = arrayOfNulls<List<HbcBody.Held>>(size)
    private var heldLeft = heldBudget

    /** What [held] gives is not all. */
    internal var isHeldLost = false
        private set

    /** Of each body, by its place in the file: the strings it names, in order. */
    private val strings = HashMap<Int, IntArray>()

    /** Of each body, by its place in the file: [HbcCodePrint] of its instructions. */
    private val prints = HashMap<Int, Long>()

    /** By the place of a body in the file: `_interopRequireWildcard` as a part of it. */
    private val inlined = HashMap<Int, List<HbcImportHelpers.Inlined>>()

    /** The places of the bodies that are `_interopRequireWildcard`. */
    private val wildcards = HashSet<Int>()

    /** Import helpers that look like Babel's but are not known, for the tests. */
    internal val unknownHelpers = TreeSet<String>()
    private val entries = ArrayList<Entry>()

    /** The entry of each module number, or -1 if there is more than one. */
    private val byId = HashMap<Int, Int>()

    /** Of each function the entry it is the factory of, -1 or [HbcScopes.SHARED]. */
    private val factories = IntArray(size) { -1 }
    private lateinit var scopes: HbcScopes
    private var globals = HashMap<HbcKey.Name, Writes>()
    private var globalsLost = false

    /** Set when the writes to exports and globals are known. */
    private var collected = false
    private var memo = HashMap<Long, Found>()

    /** What a variable holds, for each value of `used`. */
    private val variableMemo = listOf(true, false).associateWith { IdentityHashMap<HbcScopes.Variable, Found>() }
    private val esModules = HashMap<Int, EsModule>()

    /** Values that were found only after all calls before them. */
    private var retried = 0

    /** The steps the current question may still take. */
    private var left = 0

    /** The steps that all questions together may still take after the file was read: what they find is kept. */
    private var questions = allQuestionSteps

    /** What was taken of the steps for the file, of those for all questions and of [heldBudget]; for measuring. */
    internal val moduleSteps: Long get() = budget.used
    internal val usedQuestionSteps: Long get() = allQuestionSteps - questions
    internal val usedHeldBudget: Long get() = heldBudget - heldLeft

    /** What the bodies that were kept cost of [KEPT_BUDGET]. */
    public var keptCost: Long = 0
        private set

    /** What [HbcDataflow.read] could not read. */
    public lateinit var disassembly: HbcDisassembly
        private set

    /** Why no module is known although the file may have some, or null. */
    public var error: HbcOriginReason? = null
        private set

    /** The numbers of the modules, in order, without those that are not known. */
    public var modules: List<Int> = emptyList()
        private set

    /** Null if there is an [error]. */
    public var counts: HbcModuleCounts? = null
        private set

    /** The module that makes [function], directly or not; null if it is none, not known or more than one. */
    public fun owner(function: Int): Int? {
        if (error != null || !scopes.reached[function]) return null
        return entries.getOrNull(scopes.owner[function])?.takeIf { it.valid }?.id
    }

    /**
     * The strings that the functions of [module] name: names of properties and globals, and texts. They index
     * [HbcFile.strings], in order.
     */
    public fun strings(module: Int): List<Int> = named[module]?.toList().orEmpty()

    private var named: Map<Int, IntArray> = emptyMap()

    /**
     * Where [value] of [function] comes from; its facts give the value. With [used] the value is called, or a property
     * of it is read: so it is not `undefined`, which a variable is before its one write.
     */
    public fun origin(function: Int, value: HbcValue, used: Boolean = false): HbcOrigin {
        error?.let { return HbcOrigin.Unknown(it) }
        if (!scopes.reached[function]) return HbcOrigin.Unknown(HbcOriginReason.UNKNOWN_SCOPE)
        if (questions <= 0) return HbcOrigin.Unknown(HbcOriginReason.LIMIT)
        left = QUESTION_STEPS
        val found = finish(resolve(function, value, used, 0), used)
        questions -= 1 + QUESTION_STEPS - left
        if (found.reason != null) return HbcOrigin.Unknown(found.reason)
        return HbcOrigin.Known(found.atoms.mapTo(LinkedHashSet()) { (it as Value).value })
    }

    /**
     * A number for the code of [module]: two modules with the same functions have the same one, in every file of the same
     * bytecode version. Null if the module is not known.
     */
    internal fun codePrint(module: Int): Long? = modulePrints[module]

    private var modulePrints: Map<Int, Long> = emptyMap()

    /** The modules that [module] calls `dependencyMap[0]` and so on; null if that is not known or may have changed. */
    internal fun dependencies(module: Int): List<Int>? {
        val entry = byId[module]?.takeIf { it >= 0 }?.let { entries[it] }?.takeIf { !it.mapLost } ?: return null
        val array = entry.dependencies?.takeIf { it.complete && it.fields.isEmpty() } ?: return null
        return array.elements.map { (it as? HbcLiteral.Integer)?.value ?: return null }
    }

    /** The functions that run, in an order that depends on the file alone. */
    internal fun functions(): Sequence<Int> = if (error == null) scopes.functions() else emptySequence()

    internal fun body(function: Int): HbcBody = bodies[function]

    /** The names under which [module] exports something, as far as they are known. */
    internal fun exportKeys(module: Int): Set<HbcKey> {
        val exports = byId[module]?.takeIf { it >= 0 }?.let { entries[it] }?.exports ?: return emptySet()
        return exports.properties.keys + exports.replaced.write?.content?.fields?.keys.orEmpty()
    }

    /** What reading [key] from the exports of [module] gives; see [reached]. */
    internal fun exported(module: Int, key: HbcKey): Set<HbcModuleValue> {
        if (error != null || questions <= 0) return emptySet()
        left = QUESTION_STEPS
        val found = follow(Value(HbcModuleValue(module, listOf(key))), true, 0, functions = false)
        questions -= 1 + QUESTION_STEPS - left
        return found.atoms.mapNotNullTo(LinkedHashSet()) { (it as? Value)?.value }
    }

    /** What [function] puts into objects and returns, as far as it can be of a module. */
    internal fun held(function: Int): List<HbcBody.Held> = held[function].orEmpty()

    /**
     * Like [origin], but each part of an answer counts, and what an import helper makes of a module is that module: for the
     * question what other code can reach through [value].
     */
    internal fun reached(function: Int, value: HbcValue): Set<HbcModuleValue> {
        if (error != null || !scopes.reached[function] || questions <= 0) return emptySet()
        left = QUESTION_STEPS
        val all = LinkedHashSet<HbcModuleValue>()
        for (atom in resolve(function, value, true, 0).atoms) {
            val from = when (atom) {
                is Value -> atom.value
                is Imported -> atom.value
                is Native -> own(atom)
                is Index, is Function -> null
            } ?: continue
            follow(Value(from), true, 0, functions = false).atoms.mapNotNullTo(all) { (it as? Value)?.value }
        }
        questions -= 1 + QUESTION_STEPS - left
        return all
    }

    /** Whether [callee] is `require`, or a function that gives a module as [origin] follows it. */
    internal fun isFollowed(function: Int, callee: HbcValue): Boolean {
        if (error != null || questions <= 0) return false
        left = QUESTION_STEPS
        val found = resolve(function, callee, true, 0)
        val isFollowed = found.reason == null && found.atoms.all { it is Native && it.kind in LOADERS || helper(it, 0) == null }
        questions -= 1 + QUESTION_STEPS - left
        return isFollowed
    }

    /** Takes [steps] of those that all questions may take. False: there are none left. */
    internal fun charge(steps: Int): Boolean {
        questions -= steps
        return questions > 0
    }

    // ---- reading ---------------------------------------------------------------------------------------------------

    private fun read(dataflow: HbcDataflow, visitor: HbcFactsVisitor?) {
        try {
            readStrings()
            var over = false
            disassembly = dataflow.read { facts ->
                visitor?.visit(facts)
                // The visitor still gets the rest: the limit must not end the dataflow.
                if (over) return@read
                val offset = file.functions[facts.functions.first()].offset
                val names = strings[offset]?.any { isText(it, "__esModule") } ?: false
                val reader = HbcBodyReader(file, facts.facts, names)
                val body = if (facts.error == null) reader.read() else HbcBody.UNREADABLE
                try {
                    keep(body)
                    for (function in facts.functions) bodies[function] = body
                    hold(facts.functions, reader.held)
                } catch (_: HbcBudget.Over) {
                    over = true
                    bodies = emptyArray()
                }
            }
            if (over) return fail(HbcOriginReason.LIMIT)
            if (!bodies[file.globalFunction].readable) return fail(HbcOriginReason.UNKNOWN_SCOPE)
            if (!define()) return fail(HbcOriginReason.UNKNOWN_MODULE)
            scopes = HbcScopes(bodies, file.globalFunction, factories, entries.size, budget)
            for (entry in entries) {
                val f = entry.factory
                entry.trusted = f >= 0 && factories[f] >= 0 && scopes.reached[f] && !scopes.madeTwice[f] &&
                    file.functions[f].parameters == PARAMETERS
            }
            // The first round finds the exports of helpers, without which some writes of the second are not understood.
            repeat(2) {
                collect()
                forget()
            }
            name()
            count()
            modules = entries.filter { it.valid }.map { it.id }.sorted()
        } catch (_: HbcBudget.Over) {
            fail(HbcOriginReason.LIMIT)
        }
        // The steps ran out before the dataflow: the caller still gets the facts and what could not be read.
        if (!::disassembly.isInitialized) disassembly = dataflow.read { visitor?.visit(it) }
    }

    private fun keep(body: HbcBody) {
        val cost = cost(body)
        keptBudget.charge(minOf(cost, Int.MAX_VALUE.toLong()).toInt())
        keptCost += cost
    }

    /** Over the limit nothing more is kept: that matters only if a library is in the file. */
    private fun hold(functions: List<Int>, values: List<HbcBody.Held>) {
        if (values.isEmpty() || isHeldLost) return
        heldLeft -= values.sumOf { KEPT_ITEM.toLong() * (1 + ((it.value as? HbcValue.Path)?.keys?.size ?: 0)) }
        if (heldLeft < 0) {
            isHeldLost = true
            held.fill(null)
        } else {
            val kept = values.toList()
            for (function in functions) held[function] = kept
        }
    }

    private fun fail(reason: HbcOriginReason) {
        error = reason
        bodies = emptyArray()
        held = emptyArray()
        entries.clear()
        byId.clear()
        strings.clear()
        prints.clear()
        globals.clear()
        forget()
        named = emptyMap()
        modulePrints = emptyMap()
        modules = emptyList()
        counts = null
    }

    private fun isText(string: Int, text: String): Boolean =
        file.strings[string].let { it.length == text.length && it.text() == text }

    private fun readStrings() {
        val literals = HbcLiterals(file)
        val distinct = Distinct()
        val print = HbcCodePrint(file, budget)
        val helpers = HbcImportHelpers(file, budget)
        val functions = HbcImportHelpers.FUNCTIONS[file.version].orEmpty()
        var current = -1
        fun finish() {
            if (current < 0) return
            strings[current] = distinct.take()
            prints[current] = print.take()
            val inBody = helpers.take()
            if (inBody.isNotEmpty()) inlined[current] = inBody
            val loose = print.takeLoose().toULong().toString(16)
            if (loose in functions) {
                wildcards += current
            } else if (inBody.isEmpty() && !helpers.hasUnknown && strings.getValue(current).let { all -> HELPER_NAMES.all { name -> all.any { isText(it, name) } } }) {
                unknownHelpers += "${file.version} function $loose"
            }
        }
        HbcCode.read(file) { function, instruction ->
            if (function.offset != current) {
                finish()
                current = function.offset
            }
            instruction.opcode.operands.forEachIndexed { i, operand ->
                if (operand.kind == HbcOperandKind.STRING) distinct.add(instruction.operand(i).toInt())
            }
            for (case in instruction.cases) if (case.string >= 0) distinct.add(case.string)
            val literal = literals.of(instruction)
            budget.charge(1 + literals.decoded)
            print.add(instruction, literal)
            helpers.add(instruction, literal)
            fun add(values: List<HbcLiteral>) = values.forEach { if (it is HbcLiteral.Text) distinct.add(it.string) }
            when (literal) {
                is HbcConstant.ArrayOf -> add(literal.elements)
                is HbcConstant.ObjectOf -> {
                    add(literal.keys)
                    add(literal.values)
                }
                is HbcConstant.Bad, null -> Unit
            }
        }
        finish()
        unknownHelpers += helpers.unknown
    }

    /** Collects string numbers, each once. */
    private inner class Distinct {
        private val seen = IntArray(file.strings.size)
        private var round = 1
        private var found = ArrayList<Int>()

        fun add(string: Int) {
            if (seen[string] == round) return
            seen[string] = round
            budget.charge(STRING_COST)
            found += string
        }

        /** Those added since the last call, in order. */
        fun take(): IntArray {
            round++
            return found.toIntArray().also {
                it.sort()
                found = ArrayList()
            }
        }
    }

    /** Fills the table of modules. False: any number may have been defined again, so none is certain. */
    private fun define(): Boolean {
        val global = bodies[file.globalFunction]
        for (define in global.defines) {
            budget.charge(1)
            val id = whole(define.id) ?: return false
            val factory = (define.factory as? HbcValue.Closure)?.function ?: -1
            val entry = Entry(id, factory, define.dependencies)
            val number = entries.size
            entries += entry
            if (factory >= 0) factories[factory] = if (factories[factory] == -1) number else HbcScopes.SHARED
            val other = byId.put(id, number)
            if (other != null || factory < 0) {
                byId[id] = -1
                entry.valid = false
                if (other != null && other >= 0) entries[other].valid = false
            }
        }
        // Two names are two bundles, each with its own numbers.
        if (global.defines.any { it.name != global.defines.first().name }) return false
        val seen = HashSet<Int>()
        for (function in bodies.indices) {
            val body = bodies[function]
            if (function == file.globalFunction || body.defines.isEmpty()) continue
            // The same body gives the same numbers.
            if (!seen.add(file.functions[function].offset)) continue
            for (define in body.defines) {
                val id = whole(define.id) ?: return false
                byId.put(id, -1)?.let { if (it >= 0) entries[it].valid = false }
            }
        }
        return true
    }

    private fun whole(value: HbcValue): Int? =
        (value as? HbcValue.Number)?.value?.takeIf { it >= 0 && it <= Int.MAX_VALUE && it == Math.floor(it) }?.toInt()

    // ---- exports and globals ---------------------------------------------------------------------------------------

    private fun forget() {
        memo = HashMap()
        variableMemo.values.forEach { it.clear() }
        esModules.clear()
    }

    /** Finds the writes to exports and globals, and the parameters of modules that something else may have changed. */
    private fun collect() {
        // The count is that of one round, the last.
        retried = 0
        val exports = List(entries.size) { Exports() }
        val globals = HashMap<HbcKey.Name, Writes>()
        var globalsLost = scopes.anyUnread

        // Of each entry, the modules that its `module.exports` can be.
        val passedOn = arrayOfNulls<MutableSet<Int>>(entries.size)

        /** What [value] is; a value that is too far away could be the exports of any module. */
        fun find(function: Int, value: HbcValue): Found {
            val found = resolve(function, value, true, 0)
            if (found !== CUT) return found
            // A long chain of calls is no reason to stop: from the first call on, each needs only the one before it.
            retried++
            for (call in bodies[function].calls) {
                step()
                resolve(function, HbcValue.Result(call.offset), true, 0)
            }
            step()
            return resolve(function, value, true, 0).also { if (it === CUT) throw HbcBudget.Over() }
        }

        /** Something else gets [value]. A module may put its exports into its exports: that is entry [unless]. */
        fun lose(function: Int, value: HbcValue, unless: Int = -1) {
            for (atom in find(function, value).atoms) {
                if (atom !is Native) continue
                when (atom.kind) {
                    Kind.MAP -> entries[atom.entry].mapLost = true
                    Kind.MODULE -> exports[atom.entry].lost = true
                    Kind.EXPORTS, Kind.MODULE_EXPORTS -> if (atom.entry != unless) exports[atom.entry].lost = true
                    else -> Unit
                }
            }
        }

        fun members(value: HbcValue) = if (value is HbcValue.OneOf) value.values else listOf(value)

        fun write(function: Int, write: HbcBody.Write) {
            var own = -1
            for (target in members(write.target)) {
                if (target == HbcValue.Global && write.key == null) globalsLost = true
                for (atom in find(function, target).atoms) {
                    val native = atom as? Native
                    val entry = native?.entry ?: whole(atom)
                    if (entry == null || entry < 0) continue
                    if (native?.kind == Kind.MAP) entries[entry].mapLost = true
                    val found = exports[entry]
                    when (native?.kind) {
                        Kind.MODULE -> when {
                            write.key == null -> found.lost = true
                            write.key == EXPORTS -> {
                                own = entry
                                add(found.replaced, function, write)
                                for (value in members(write.value)) for (other in find(function, value).atoms) {
                                    val to = whole(other)
                                    if (to != null) passedOn[entry] = (passedOn[entry] ?: TreeSet()).also { it += to }
                                }
                            }
                        }
                        Kind.EXPORTS, Kind.MODULE_EXPORTS, null -> {
                            own = entry
                            if (write.key == null) {
                                found.anyProperty = true
                            } else {
                                val writes = found.properties.getOrPut(write.key) {
                                    budget.charge(KEPT)
                                    Written()
                                }
                                add(writes, function, write)
                                if (native?.kind == Kind.EXPORTS) {
                                    writes.original = true
                                } else {
                                    add(writes.passed, function, write)
                                }
                                // `require(1).x = ...` in another module: no answer either, see [passOn].
                                if (native == null) writes.count++
                            }
                        }
                        else -> Unit
                    }
                }
            }
            for (value in members(write.value)) lose(function, value, own)
            if (write.key is HbcKey.Name) {
                val writes = globals.getOrPut(write.key) {
                    budget.charge(KEPT)
                    Writes()
                }
                // A write to another object may be one to the global object by another name.
                add(writes, function, write)
                if (write.target != HbcValue.Global) writes.count++
            }
        }

        for (function in scopes.functions()) {
            val body = bodies[function]
            for (value in body.given) lose(function, value.also { step() })
            for (write in body.writes) write(function, write.also { step() })
            for (write in body.slotWrites) {
                step()
                budget.charge(scopes.cost(write.scope))
                val variables = scopes.variables(function, write.scope, write.slot)
                // Where the variable is read, its value has a reason and no parameters: these are lost here.
                val hidden = variables == null || variables.any { it.writes > 1 } ||
                    find(function, write.value).reason != null
                if (hidden) for (value in members(write.value)) lose(function, value)
            }
        }
        for (number in entries.indices) passOn(exports, passedOn, number)
        for ((number, entry) in entries.withIndex()) {
            if (scopes.isUnread(number)) {
                entry.mapLost = true
                exports[number].lost = true
            }
            entry.exports = exports[number]
        }
        this.globals = globals
        this.globalsLost = globalsLost
        collected = true
    }

    /** The entry whose exports [atom] is, or can be. */
    private fun whole(atom: Atom): Int? {
        val value = (atom as? Value)?.value ?: (atom as? Imported)?.value ?: return null
        return byId[value.module]?.takeIf { it >= 0 && value.names.isEmpty() }
    }

    /** After `module.exports = require(1)`, what is written to `module.exports` of entry [from] is written to module 1. */
    private fun passOn(exports: List<Exports>, passedOn: Array<MutableSet<Int>?>, from: Int) {
        val written = exports[from]
        if (passedOn[from] == null || written.properties.isEmpty() && !written.anyProperty) return
        val own = written.properties.entries.map { (key, writes) -> key to writes.passed }.filter { it.second.count > 0 }
        val seen = hashSetOf(from)
        val open = ArrayList(passedOn[from].orEmpty())
        while (open.isNotEmpty()) {
            val to = open.removeLast()
            budget.charge(1 + own.size)
            if (!seen.add(to)) continue
            if (written.anyProperty) exports[to].anyProperty = true
            for ((key, writes) in own) {
                val there = exports[to].properties.getOrPut(key) {
                    budget.charge(KEPT)
                    Written()
                }
                // One more than there are: it may never run, so it takes an answer away, but is none.
                there.count += writes.count + 1
            }
            open += passedOn[to].orEmpty()
        }
    }

    /** One step of the file; the next question starts. */
    private fun step() {
        budget.charge(1)
        left = QUESTION_STEPS
    }

    private fun add(writes: Writes, function: Int, write: HbcBody.Write) {
        if (write.value == HbcValue.Undefined) {
            writes.startsUndefined = true
        } else if (writes.count++ == 0) {
            writes.function = function
            writes.write = write
        }
    }

    // ---- values ----------------------------------------------------------------------------------------------------

    private fun reason(reason: HbcOriginReason) = REASONS.getValue(reason)

    private fun one(atom: Atom) = Found(setOf(atom), null)

    /** All of [parts], or the reason of the first that has one. */
    private inline fun <T> union(parts: Iterable<T>, find: (T) -> Found): Found {
        var all: Set<Atom>? = null
        for (part in parts) {
            val found = find(part)
            if (found.reason != null) return found
            all = if (all == null) found.atoms else all + found.atoms
            if (all.size > MAX_VALUES) return reason(HbcOriginReason.LIMIT)
        }
        return Found(all ?: return reason(HbcOriginReason.UNKNOWN_VALUE), null)
    }

    private fun charged(count: Int): Boolean {
        left -= count
        // Only while the file is read: later questions have limits of their own.
        if (counts == null) budget.charge(count)
        return left >= 0
    }

    private fun keep(cost: Int) = if (counts == null) budget.charge(cost) else questions -= cost

    /** What [make] gives, once. A question for [key] that needs its own answer is a circle. */
    private inline fun remember(key: Long, make: () -> Found): Found {
        memo[key]?.let { return it }
        memo[key] = reason(HbcOriginReason.CIRCLE)
        keep(KEPT)
        val found = make()
        keep(ATOM * found.atoms.size)
        if (found === CUT) memo.remove(key) else memo[key] = found
        return found
    }

    private fun resolve(function: Int, value: HbcValue, used: Boolean, depth: Int): Found {
        if (depth > MAX_DEPTH || !charged(1)) return CUT
        return when (value) {
            HbcValue.Unknown -> reason(HbcOriginReason.UNKNOWN_VALUE)
            is HbcValue.Param -> parameter(function, value.number)
            is HbcValue.Number -> whole(value)?.let { one(Index(it)) } ?: reason(HbcOriginReason.NOT_A_MODULE)
            is HbcValue.Closure -> one(Function(value.function))
            is HbcValue.Result -> remember(key(function, value.offset)) { result(function, value.offset, depth + 1) }
            is HbcValue.Slot -> variable(function, value, used, depth + 1)
            is HbcValue.Path -> path(function, value, depth)
            // Calling or reading from `undefined` or `null` throws.
            is HbcValue.OneOf -> wildcard(function, value, depth) ?: union(value.values.filterNot { used && (it == HbcValue.Undefined || it == HbcValue.Null) }) {
                resolve(function, it, used, depth + 1)
            }
            else -> reason(HbcOriginReason.NOT_A_MODULE)
        }
    }

    /** What `import * as` gives where the helper is a part of [function]: null if [value] is not that. */
    private fun wildcard(function: Int, value: HbcValue.OneOf, depth: Int): Found? {
        val all = inlined[file.functions[function].offset] ?: return null
        if (!charged(all.size)) return CUT
        val helper = all.firstOrNull { HbcValue.Made(it.made) in value.values && HbcValue.Result(it.cached) in value.values } ?: return null
        val given = value.values - HbcValue.Made(helper.made) - HbcValue.Result(helper.cached)
        return imported(resolve(function, given.singleOrNull() ?: return null, false, depth + 1), true)
    }

    /** What an import helper makes of the module [given]; with [all] it is `import * as`. */
    private fun imported(given: Found, all: Boolean): Found {
        if (given.reason != null) return given
        return union(given.atoms) {
            val value = (it as? Value)?.value ?: (it as? Native)?.let { native -> own(native) }
            if (value == null) reason(HbcOriginReason.NOT_A_MODULE) else one(Imported(value, all))
        }
    }

    /** Whether the instruction at [offset] of [function] is one of an import helper: it reads and copies, and changes nothing. */
    internal fun isImportHelper(function: Int, offset: Int): Boolean {
        val body = file.functions[function].offset
        return body in wildcards || inlined[body].orEmpty().any { offset >= it.start && offset < it.end }
    }

    private fun key(function: Int, offset: Int): Long = (function.toLong() shl 32) or (offset.toLong() and 0xffffffffL)

    private fun parameter(function: Int, number: Long): Found {
        val entry = factories[function]
        if (entry < 0 || !entries[entry].trusted) return reason(HbcOriginReason.PARAMETER)
        val kind = when (number) {
            2L -> Kind.REQUIRE
            3L -> Kind.IMPORT_DEFAULT
            4L -> Kind.IMPORT_ALL
            5L -> Kind.MODULE
            6L -> Kind.EXPORTS
            7L -> Kind.MAP
            else -> return reason(HbcOriginReason.NOT_A_MODULE)
        }
        return one(Native(kind, entry))
    }

    private fun variable(function: Int, slot: HbcValue.Slot, used: Boolean, depth: Int): Found {
        if (!charged(scopes.cost(slot.scope))) return CUT
        val variables = scopes.variables(function, slot.scope, slot.slot) ?: return reason(HbcOriginReason.UNKNOWN_SCOPE)
        return union(variables) { variable ->
            when {
                variable.writes == 0 -> reason(HbcOriginReason.NO_WRITE)
                variable.writes > 1 || variable.startsUndefined && !used -> reason(HbcOriginReason.SEVERAL_WRITES)
                // Several names lead to one variable: the circle is cut at the write, which is the same for all.
                else -> resolveOnce(variable, used, depth)
            }
        }
    }

    private fun resolveOnce(variable: HbcScopes.Variable, used: Boolean, depth: Int): Found {
        val memo = variableMemo.getValue(used)
        memo[variable]?.let { return it }
        memo[variable] = reason(HbcOriginReason.CIRCLE)
        val found = resolve(variable.function, variable.value, used, depth)
        keep(ATOM * found.atoms.size)
        // From nearer by it can be found.
        if (found === CUT) memo.remove(variable) else memo[variable] = found
        return found
    }

    private fun path(function: Int, path: HbcValue.Path, depth: Int): Found {
        val name = path.keys.first()
        if (path.base != HbcValue.Global) {
            return keys(resolve(function, path.base, true, depth + 1), path.keys, depth)
        }
        val writes = globals[name as? HbcKey.Name ?: return reason(HbcOriginReason.NOT_A_MODULE)]
        val write = writes?.write
        return when {
            globalsLost -> reason(HbcOriginReason.UNKNOWN_SCOPE)
            writes == null || write == null -> reason(HbcOriginReason.NO_WRITE)
            writes.count > 1 || write.getter >= 0 -> reason(HbcOriginReason.SEVERAL_WRITES)
            else -> {
                val rest = path.keys.drop(1)
                keys(resolve(writes.function, write.value, true, depth + 1), rest, depth)
            }
        }
    }

    /** What reading [keys] from [base] gives. */
    private fun keys(base: Found, keys: List<HbcKey>, depth: Int): Found {
        var found = base
        for (key in keys) {
            if (found.reason != null) return found
            if (!charged(found.atoms.size)) return CUT
            found = union(found.atoms) { property(it, key, depth) }
        }
        return found
    }

    private fun property(atom: Atom, key: HbcKey, depth: Int): Found = when (atom) {
        is Native -> when (atom.kind) {
            Kind.MAP -> {
                val entry = entries[atom.entry]
                val id = entry.dependencies?.takeIf { key is HbcKey.Index && !entry.mapLost }?.get(key)?.let { whole(it) }
                if (id == null) reason(HbcOriginReason.UNKNOWN_INDEX) else one(Index(id))
            }
            Kind.MODULE ->
                if (key == EXPORTS) one(Native(Kind.MODULE_EXPORTS, atom.entry)) else reason(HbcOriginReason.NOT_A_MODULE)
            Kind.EXPORTS, Kind.MODULE_EXPORTS -> own(atom)?.let { property(Value(it), key, depth) }
                ?: reason(HbcOriginReason.NOT_A_MODULE)
            else -> reason(HbcOriginReason.NOT_A_MODULE)
        }
        is Value -> append(atom.value, key)
        is Imported -> imported(atom, key, depth)
        is Index, is Function -> reason(HbcOriginReason.NOT_A_MODULE)
    }

    private fun append(value: HbcModuleValue, key: HbcKey): Found =
        if (value.names.size >= MAX_NAMES) reason(HbcOriginReason.LIMIT) else one(Value(value.copy(names = value.names + key)))

    /** The exports of the module [native] belongs to, if it is known that they are what [native] is. */
    private fun own(native: Native): HbcModuleValue? {
        if (native.kind != Kind.EXPORTS && native.kind != Kind.MODULE_EXPORTS) return null
        val entry = entries[native.entry]
        if (!collected || !entry.valid) return null
        if (native.kind == Kind.EXPORTS && (entry.exports.replaced.count > 0 || entry.exports.lost)) return null
        return HbcModuleValue(entry.id, emptyList())
    }

    private fun imported(atom: Imported, key: HbcKey, depth: Int): Found {
        val value = atom.value
        val es = if (value.names.isEmpty()) esModule(value.module, depth) else EsModule.UNKNOWN
        val isDefault = key == DEFAULT
        return when {
            isDefault && es == EsModule.NO -> one(Value(value))
            isDefault && es == EsModule.UNKNOWN -> union(listOf(append(value, key), one(Value(value)))) { it }
            // Otherwise the object has `default` only, so that this is undefined.
            isDefault || atom.all || es == EsModule.YES -> append(value, key)
            else -> reason(HbcOriginReason.INTEROP)
        }
    }

    /** What the call at [offset] gives. */
    private fun result(function: Int, offset: Int, depth: Int): Found {
        val call = bodies[function].call(offset)
        if (call == null || call.kind != HbcCallKind.CALL) return reason(HbcOriginReason.CALL_RESULT)
        val callee = resolve(function, call.callee, true, depth)
        if (callee.reason != null) return callee
        return union(callee.atoms) { result(function, call, it, depth) }
    }

    private fun result(function: Int, call: HbcBody.Call, callee: Atom, depth: Int): Found {
        val argument = call.argument ?: return reason(HbcOriginReason.CALL_RESULT)
        if (callee is Native) {
            if (callee.kind !in LOADERS) return reason(HbcOriginReason.CALL_RESULT)
            val index = resolve(function, argument, false, depth + 1)
            if (index.reason != null) return index
            return union(index.atoms) { atom ->
                val id = (atom as? Index)?.id ?: return reason(HbcOriginReason.UNKNOWN_INDEX)
                if ((byId[id] ?: -1) < 0) return reason(HbcOriginReason.UNKNOWN_MODULE)
                val value = HbcModuleValue(id, emptyList())
                when (callee.kind) {
                    Kind.REQUIRE -> one(Value(value))
                    Kind.IMPORT_ALL -> one(Imported(value, true))
                    else -> imported(Imported(value, false), DEFAULT, depth)
                }
            }
        }
        helper(callee, depth)?.let { return it }
        val all = helperFunctions(callee, depth).atoms.any { it is Function && isWildcard(it.function) }
        // Its second argument chooses another way.
        if (all && call.hasMore) return reason(HbcOriginReason.CALL_RESULT)
        return imported(resolve(function, argument, false, depth + 1), all)
    }

    private fun isWildcard(function: Int) = file.functions[function].offset in wildcards

    private fun helperFunctions(callee: Atom, depth: Int): Found = when (callee) {
        is Function -> one(callee)
        is Value -> follow(callee, true, depth, functions = true)
        else -> reason(HbcOriginReason.CALL_RESULT)
    }

    /** Null if [callee] is one of Babel's two import helpers, made here or exported by a module; else what its call gives. */
    private fun helper(callee: Atom, depth: Int): Found? {
        val functions = helperFunctions(callee, depth)
        if (functions.reason != null) return functions
        val isHelper = functions.atoms.all { it is Function && bodies[it.function].isInterop } ||
            functions.atoms.all { it is Function && isWildcard(it.function) }
        return if (isHelper) null else reason(HbcOriginReason.CALL_RESULT)
    }

    // ---- exports ---------------------------------------------------------------------------------------------------

    /** The answer for the caller: exports that come from other modules are followed, and only modules are left. */
    private fun finish(found: Found, used: Boolean): Found {
        if (found.reason != null) return found
        return union(found.atoms) { atom ->
            when (atom) {
                is Value -> follow(atom, used, 0, functions = false)
                is Native -> own(atom)?.let { follow(Value(it), used, 0, functions = false) } ?: reason(HbcOriginReason.NOT_A_MODULE)
                is Imported -> whole(atom, 0)?.let { follow(Value(it), used, 0, functions = false) }
                    ?: reason(HbcOriginReason.INTEROP)
                is Index, is Function -> reason(HbcOriginReason.NOT_A_MODULE)
            }
        }
    }

    /** The module itself, if the helper gives that. */
    private fun whole(atom: Imported, depth: Int): HbcModuleValue? =
        atom.value.takeIf { it.names.isEmpty() && esModule(it.module, depth) == EsModule.YES }

    /**
     * Goes from an export to the module it comes from, as long as that is certain. With [functions] a function at the
     * end is given as well; otherwise the name of its export is.
     */
    private fun follow(from: Value, used: Boolean, depth: Int, functions: Boolean): Found {
        val done = LinkedHashSet<Atom>()
        val seen = hashSetOf<Atom>(from)
        var open: List<Value> = listOf(from)
        repeat(MAX_FOLLOW + 1) {
            val next = ArrayList<Value>()
            for (value in open) {
                val found = exported(value.value, used, depth + 1)
                val atoms = found?.atoms.orEmpty().map { atom ->
                    when (atom) {
                        is Native -> own(atom)?.let { Value(it) }
                        is Imported -> whole(atom, depth + 1)?.let { Value(it) }
                        is Function -> atom.takeIf { functions }
                        is Value -> atom
                        is Index -> null
                    }
                }
                if (found?.reason == HbcOriginReason.CIRCLE) return reason(HbcOriginReason.CIRCLE)
                if (functions && found === CUT) return CUT
                if (atoms.isEmpty() || null in atoms || atoms.singleOrNull() == value) {
                    done += value
                    continue
                }
                for (atom in atoms) {
                    if (atom is Function) {
                        done += atom
                    } else if (atom is Value && atom !in done) {
                        if (!seen.add(atom)) return reason(HbcOriginReason.CIRCLE)
                        next += atom
                    }
                }
            }
            if (done.size + next.size > MAX_VALUES) return reason(HbcOriginReason.LIMIT)
            if (next.isEmpty()) return Found(done, null)
            open = next
        }
        return reason(HbcOriginReason.LIMIT)
    }

    /** What was written to the export that [value] names; null or a reason if that is not certain. */
    private fun exported(value: HbcModuleValue, used: Boolean, depth: Int): Found? {
        val entry = byId[value.module]?.takeIf { it >= 0 && collected }?.let { entries[it] } ?: return null
        val exports = entry.exports
        if (exports.lost) return null
        val whole = exports.replaced
        val key = value.names.firstOrNull()
        val rest = value.names.drop(1)
        if (key != null && !exports.anyProperty) {
            val writes = exports.properties[key]
            val isSelf = whole.count == 0 || isSelf(whole, depth)
            if (writes != null) {
                if (!isSelf && writes.original) return null
                val write = writes.write.takeIf { writes.count == 1 } ?: return null
                val usedNow = used || rest.isNotEmpty()
                if (writes.startsUndefined && !usedNow) return null
                // The object given as a whole may have had this property before.
                val isNew = isSelf || whole.write?.content?.let { it.complete && it[key] == null } ?: isFunction(whole, depth)
                if (!isNew) return null
                val found = if (write.getter < 0) {
                    resolve(writes.function, write.value, usedNow, depth + 1)
                } else {
                    val body = bodies.getOrNull(write.getter)
                    val home = scopes.reached[write.getter]
                    val returned = body?.returned?.takeIf { home } ?: return null
                    resolve(write.getter, returned, usedNow, depth + 1)
                }
                return keys(found, rest, depth + 1)
            }
            if (isSelf) return null
            val content = whole.write?.content
            if (whole.count == 1 && content != null) {
                val field = content[key] ?: return null
                return keys(resolve(whole.function, field, used || rest.isNotEmpty(), depth + 1), rest, depth + 1)
            }
        }
        if (key != null && exports.anyProperty) return null
        val write = whole.write?.takeIf { whole.count == 1 && it.getter < 0 } ?: return null
        // A property set on what is another module's object is one of that module as well: [passOn] counts it there.
        val found = resolve(whole.function, write.value, true, depth + 1)
        return keys(found, value.names, depth + 1)
    }

    private fun single(writes: Writes, depth: Int): Atom? {
        val write = writes.write?.takeIf { writes.count == 1 && it.getter < 0 } ?: return null
        return resolve(writes.function, write.value, true, depth + 1).atoms.singleOrNull()
    }

    /** `module.exports = exports` changes nothing. */
    private fun isSelf(replaced: Writes, depth: Int): Boolean =
        (single(replaced, depth) as? Native)?.let { it.kind == Kind.EXPORTS || it.kind == Kind.MODULE_EXPORTS } ?: false

    private fun isFunction(replaced: Writes, depth: Int): Boolean = single(replaced, depth) is Function

    /** Whether the exports of [module] have a true `__esModule`. */
    private fun esModule(module: Int, depth: Int): EsModule {
        if (!collected || depth > MAX_DEPTH) return EsModule.UNKNOWN
        esModules[module]?.let { return it }
        esModules[module] = EsModule.UNKNOWN
        return findEsModule(module, depth + 1).also { esModules[module] = it }
    }

    private fun findEsModule(module: Int, depth: Int): EsModule {
        val exports = byId[module]?.takeIf { it >= 0 }?.let { entries[it] }?.exports ?: return EsModule.UNKNOWN
        val writes = exports.properties[ES_MODULE]
        val isSelf = exports.replaced.count == 0 || isSelf(exports.replaced, depth)
        val written = when {
            writes == null -> null
            writes.count == 1 && writes.write?.value == HbcValue.Bool(true) && (isSelf || !writes.original) -> EsModule.YES
            else -> EsModule.UNKNOWN
        }
        val sure = !exports.lost && !exports.anyProperty
        if (isSelf) return written ?: if (sure) EsModule.NO else EsModule.UNKNOWN
        val whole = exports.replaced.write
        if (exports.replaced.count != 1 || whole == null || exports.lost) return EsModule.UNKNOWN
        if (written != null) return written
        val content = whole.content
        if (content != null) {
            return when (content[ES_MODULE]) {
                null -> if (sure) EsModule.NO else EsModule.UNKNOWN
                HbcValue.Bool(true) -> EsModule.YES
                else -> EsModule.UNKNOWN
            }
        }
        return when (val atom = single(exports.replaced, depth)) {
            is Function -> if (sure) EsModule.NO else EsModule.UNKNOWN
            is Value -> if (atom.value.names.isEmpty()) esModule(atom.value.module, depth) else EsModule.UNKNOWN
            else -> EsModule.UNKNOWN
        }
    }

    // ---- results ---------------------------------------------------------------------------------------------------

    private fun name() {
        val functions = TreeMap<Int, ArrayList<IntArray>>()
        val code = HashMap<Int, Long>()
        for (function in scopes.functions()) {
            val id = owner(function) ?: continue
            // An empty function lies at the place of another one, which can be of any module.
            if (file.functions[function].size == 0) continue
            // A sum: the order of the functions in the file says nothing.
            prints[file.functions[function].offset]?.let { code.merge(id, HbcCodePrint.mix(it), Long::plus) }
            functions.getOrPut(id) { ArrayList() } += strings[file.functions[function].offset] ?: continue
        }
        val distinct = Distinct()
        named = functions.mapValues { (_, parts) ->
            for (part in parts) {
                budget.charge(1 + part.size)
                part.forEach { distinct.add(it) }
            }
            distinct.take()
        }
        modulePrints = code
        strings.clear()
        prints.clear()
    }

    private fun count() {
        var directCalls = 0
        var directResolved = 0
        var nestedCalls = 0
        var nestedResolved = 0
        var helperCalls = 0
        var otherCalls = 0
        var otherResolved = 0
        val requireReasons = EnumMap<HbcOriginReason, Int>(HbcOriginReason::class.java)
        val calleeReasons = EnumMap<HbcOriginReason, Int>(HbcOriginReason::class.java)
        for (function in scopes.functions()) {
            if (scopes.owner[function] < 0) continue
            for (call in bodies[function].calls) {
                if (call.kind == HbcCallKind.BUILTIN) continue
                step()
                val callee = resolve(function, call.callee, true, 0)
                if (callee.reason == null && callee.atoms.all { it is Native && it.kind in LOADERS }) {
                    val found = resolve(function, HbcValue.Result(call.offset), true, 0)
                    val direct = factories[function] >= 0
                    if (direct) directCalls++ else nestedCalls++
                    if (found.reason != null) {
                        requireReasons.merge(found.reason, 1, Int::plus)
                    } else if (direct) {
                        directResolved++
                    } else {
                        nestedResolved++
                    }
                    continue
                }
                if (callee.reason == null && callee.atoms.all { helper(it, 0) == null }) {
                    helperCalls++
                    continue
                }
                otherCalls++
                val origin = finish(callee, true)
                if (origin.reason == null) otherResolved++ else calleeReasons.merge(origin.reason, 1, Int::plus)
            }
        }
        val unknown = byId.values.count { it < 0 }
        counts = HbcModuleCounts(
            byId.size - unknown, unknown, directCalls, directResolved, nestedCalls, nestedResolved, helperCalls, otherCalls,
            otherResolved, requireReasons, calleeReasons, retried,
        )
    }

    public companion object {
        /**
         * The default limit for the bodies that are kept: [KEPT_BODY] each, [KEPT_ITEM] for each thing in one, each
         * member of a set of values and each key of a path, and [KEPT_ELEMENT] for each element of an array. At the limit
         * they are dropped and no module is known.
         */
        public const val KEPT_BUDGET: Long = 100_000_000
        internal const val HELD_BUDGET: Long = 30_000_000

        /** The default limit for the steps of the work after the dataflow. */
        internal const val MODULE_STEPS: Long = 100_000_000
        private const val KEPT_BODY = 100
        private const val KEPT_ITEM = 50
        private const val KEPT_ELEMENT = 8

        /** What keeping [body] costs of [KEPT_BUDGET]. */
        internal fun cost(body: HbcBody): Long {
            var cost = KEPT_BODY.toLong() + KEPT_ITEM.toLong() * (
                body.calls.size + body.children.size + body.scopes.size + body.slotWrites.size + body.writes.size +
                    body.given.size + body.defines.size
                )
            fun value(value: HbcValue?) {
                when (value) {
                    is HbcValue.OneOf -> value.values.forEach {
                        cost += KEPT_ITEM
                        value(it)
                    }
                    is HbcValue.Path -> {
                        cost += KEPT_ITEM.toLong() * value.keys.size
                        value(value.base)
                    }
                    else -> Unit
                }
            }
            fun content(content: HbcObject?) {
                if (content == null) return
                cost += KEPT_ITEM.toLong() * content.fields.size + KEPT_ELEMENT.toLong() * content.elements.size
                content.fields.values.forEach(::value)
            }
            body.calls.forEach {
                value(it.callee)
                value(it.argument)
                cost += KEPT_ITEM.toLong() * it.others.size
                it.others.forEach(::value)
            }
            body.slotWrites.forEach { value(it.value) }
            body.writes.forEach {
                value(it.target)
                value(it.value)
                content(it.content)
            }
            body.given.forEach(::value)
            body.defines.forEach {
                value(it.factory)
                value(it.id)
                content(it.dependencies)
            }
            value(body.returned)
            return cost
        }

        /** `this`, global, require, importDefault, importAll, module, exports, dependencyMap. */
        private const val PARAMETERS = 8
        private const val MAX_VALUES = 16
        private const val MAX_NAMES = 16
        private const val MAX_FOLLOW = 8
        private const val MAX_DEPTH = 200
        private const val QUESTION_STEPS = 100_000

        /** The default limit for the steps of all questions together. */
        public const val ALL_QUESTION_STEPS: Long = 200_000_000

        /** The steps that something costs which is kept: they limit the memory. */
        private const val KEPT = 50
        private const val STRING_COST = 5
        private const val ATOM = 25
        private val EXPORTS = HbcKey.Name("exports", -1)
        private val DEFAULT = HbcKey.Name("default", -1)
        /** What a body that may be `_interopRequireWildcard` names. */
        private val HELPER_NAMES = listOf("__esModule", "WeakMap", "getOwnPropertyDescriptor")
        private val ES_MODULE = HbcKey.Name("__esModule", -1)
        private val LOADERS = setOf(Kind.REQUIRE, Kind.IMPORT_DEFAULT, Kind.IMPORT_ALL)
        private val REASONS = HbcOriginReason.entries.associateWith { Found(emptySet(), it) }

        /** [HbcOriginReason.LIMIT] because of the steps, not of the value. Compared by identity, and never kept. */
        private val CUT = Found(emptySet(), HbcOriginReason.LIMIT)

        /**
         * Reads all functions of [file] with [dataflow], which must be one of the same file. A file that is not made by
         * Metro has no modules and no [error]. [steps] limits the work after the dataflow, and with it the memory. [visitor]
         * gets the facts of every body, also of those with an [HbcFunctionFacts.error]; the dataflow runs once. [kept]
         * limits the bodies that are held, and [questionSteps] all calls of [origin] together.
         */
        public fun read(
            file: HbcFile, dataflow: HbcDataflow = HbcDataflow(file), steps: Long = MODULE_STEPS, visitor: HbcFactsVisitor? = null,
            kept: Long = KEPT_BUDGET, questionSteps: Long = ALL_QUESTION_STEPS,
        ): HbcModules = HbcModules(file, steps, kept, questionSteps, HELD_BUDGET).also { it.read(dataflow, visitor) }

        /** [read] with another [HELD_BUDGET], to measure what a larger one costs. The scanner does not use it. */
        internal fun readHolding(file: HbcFile, dataflow: HbcDataflow, heldBudget: Long, visitor: HbcFactsVisitor?): HbcModules =
            HbcModules(file, MODULE_STEPS, KEPT_BUDGET, ALL_QUESTION_STEPS, heldBudget).also { it.read(dataflow, visitor) }
    }
}
