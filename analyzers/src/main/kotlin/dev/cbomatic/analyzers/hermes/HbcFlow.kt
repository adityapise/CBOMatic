package dev.cbomatic.analyzers.hermes

import dev.cbomatic.analyzers.hermes.HbcValue.Made
import dev.cbomatic.analyzers.hermes.HbcValue.OneOf
import dev.cbomatic.analyzers.hermes.HbcValue.Unknown
import java.util.BitSet
import java.util.PriorityQueue

/**
 * The dataflow of [HbcDataflow] for one body with one frame size and one exception table. Used once.
 *
 * A state is what each register holds and the contents of the objects and environments made here ([Cell]). What keeps
 * it true:
 * - [Made] and [HbcScope.Own] mean what the instruction made the last time it ran. When it runs again, older mentions
 *   become unknown.
 * - Whenever a mention of an object is lost in [Unknown], or leaves the function, the object escapes with all it
 *   reaches. So code outside, and writes through an unknown value, can change escaped objects only.
 * - Any instruction that may run other JavaScript, a getter or `valueOf` too, makes the contents of escaped objects
 *   unknown for good ([Cell.lost]): they may be frozen or have setters by then. An environment can be written again.
 */
internal class HbcFlow(
    private val file: HbcFile,
    private val literals: HbcLiterals,
    private val rules: Array<HbcRule>,
    private val code: List<HbcInstruction>,
    private val frame: Int,
    private val handlers: List<HbcHandler>,
    private val limit: Long,
) {
    private enum class Kind { SCOPE, OBJECT, ARRAY }

    /** The contents of an object, an array or an environment, whose slots are the indexes. */
    private data class Cell(
        val kind: Kind,
        val fields: Map<HbcKey, HbcValue> = emptyMap(),
        /** An absent field was never set here. */
        val complete: Boolean = true,
        val elements: List<HbcLiteral>? = null,
        val parent: HbcScope? = null,
        val escaped: Boolean = false,
        val lost: Boolean = false,
    ) {
        /** Null if the field was never set. */
        fun get(key: HbcKey): HbcValue? =
            fields[key] ?: HbcObject.element(elements, key) ?: if (complete) null else Unknown

        /** What it costs to look at every value in it, also at those of a set. */
        val size: Int get() = 1 + fields.values.sumOf { sizeOf(it) }
    }

    private inner class State(val registers: Array<HbcValue>, val cells: HashMap<Int, Cell>) {
        /** The escaped cells that still have contents, or null in a state that no instructions run on. */
        private var exposed: HashSet<Int>? = null

        fun expose() {
            exposed = HashSet()
            for ((id, cell) in cells) if (cell.escaped && !cell.lost) exposed?.add(id)
        }

        fun escape(values: Collection<HbcValue>) {
            val work = ArrayList<Int>()
            for (value in values) {
                // One value can be a set of 16, and reading an unknown key gives the fields of 16 objects.
                charge(members(value).size)
                mentions(value, all = false) { work += it }
            }
            while (work.isNotEmpty()) {
                val id = work.removeLast()
                val cell = cells.getValue(id)
                if (cell.escaped) continue
                charge(cell.size)
                cells[id] = cell.copy(escaped = true)
                exposed?.add(id)
                contents(cell) { work += it }
            }
        }

        fun escape(value: HbcValue) {
            if (value is Made || value is OneOf || value is HbcValue.Closure || value is HbcValue.Environment) {
                escape(listOf(value))
            }
        }

        /** Other JavaScript may run now. */
        fun disturb() {
            for (id in exposed.orEmpty()) {
                charge(1)
                val cell = cells.getValue(id)
                cells[id] = if (cell.kind == Kind.SCOPE) {
                    cell.copy(fields = emptyMap(), complete = false)
                } else {
                    Cell(cell.kind, complete = false, escaped = true, lost = true)
                }
            }
            // Not `clear`: that, and every later walk, takes as long as the set was ever large.
            if (!exposed.isNullOrEmpty()) exposed = HashSet()
        }

        /** Instruction [id] runs again: what it gave before has no name any more. */
        fun outdate(id: Int) {
            val leaks = ArrayList<HbcValue>()
            charge(registers.sumOf { sizeOf(it) })
            for (i in registers.indices) registers[i] = outdated(registers[i], id, leaks)
            for (entry in cells) {
                val cell = entry.value
                charge(cell.size)
                var fields = cell.fields
                if (fields.values.any { names(it, id) }) {
                    fields = fields.mapValues { outdated(it.value, id, leaks) }
                }
                val parent = cell.parent.takeUnless { it == HbcScope.Own(id) }
                if (fields !== cell.fields || parent != cell.parent) entry.setValue(tidy(cell.copy(fields = fields, parent = parent)))
            }
            escape(leaks)
        }

        fun create(id: Int, cell: Cell) {
            val old = cells[id]
            if (old != null) {
                var known = false
                for (value in registers) mentions(value, all = false) { if (it == id) known = true }
                for ((other, holder) in cells) if (other != id) contents(holder) { if (it == id) known = true }
                if (known) {
                    // These mentions become unknown, and what the old cell holds can then be changed through them.
                    escape(old.fields.values)
                    old.parent?.let { escape(HbcValue.Environment(it)) }
                }
                outdate(id)
                exposed?.remove(id)
            }
            cells[id] = cell
            if (cell.escaped && !cell.lost) exposed?.add(id)
        }

        /** The contents of [id] can be anything. */
        fun clear(id: Int) {
            val cell = cells.getValue(id)
            escape(cell.fields.values)
            cells[id] = cells.getValue(id).copy(fields = emptyMap(), complete = false, elements = null)
        }

        /** Field [key] of [id] is written, or that of another object: it holds the old value or a new one. */
        fun blur(id: Int, key: HbcKey) {
            cells.getValue(id).fields[key]?.let { escape(it) }
            set(id, key, Unknown)
        }

        fun set(id: Int, key: HbcKey, value: HbcValue) {
            val cell = cells.getValue(id)
            if (cell.lost) return escape(value)
            if (cell.kind == Kind.ARRAY && key is HbcKey.Name && key.text == "length") {
                // This drops elements.
                escape(value)
                return clear(id)
            }
            charge(cell.size)
            if (key in cell.fields || cell.fields.size < MAX_FIELDS) {
                cells[id] = tidy(cell.copy(fields = cell.fields + (key to value)))
            } else {
                escape(value)
                val hidden = HbcObject.element(cell.elements, key) != null
                cells[id] = tidy(cells.getValue(id).copy(complete = false, elements = if (hidden) null else cell.elements))
            }
            if (cell.escaped) {
                escape(value)
                exposed?.add(id)
            }
        }
    }

    private class OverLimit : Exception(null, null, false, false)

    var steps = 0L
        private set

    private fun charge(count: Int) {
        steps += count
        if (steps > limit) throw OverLimit()
    }

    private val old = file.version == 96

    /** Register `frame - reserved - i` holds argument i of a call. */
    private val reserved = if (old) 7 else 8
    private val throwTypeError = if (old) 42L else 44L

    private val constants = HashMap<Int, HbcConstant?>()
    private val names = HashMap<Int, HbcKey?>()

    /** One object for the same text at many indexes, so that comparing keys does not read the text. */
    private val texts = HashMap<String, String>()

    /** Of each instruction: the instruction its exceptions go to, or -1. */
    private var handlerOf = IntArray(0)

    /** Of each instruction: whether it may run more than once. */
    private var repeats = BitSet()

    /** The states before the instructions where blocks start. */
    private val before = arrayOfNulls<State>(code.size)
    private var starts = BitSet()

    /** The blocks still to run, the first one first, and which of them are in it. */
    private val work = PriorityQueue<Int>()
    private val waiting = BitSet()

    /** The instruction that runs now, and where what it does is written down after the fixpoint. */
    private var at = 0
    private var facts: MutableList<HbcFact>? = null

    /** The facts of the body, or null if they need more steps than the limit. */
    fun run(): List<HbcFact>? = try {
        solve()
    } catch (_: OverLimit) {
        null
    }

    private fun solve(): List<HbcFact> {
        charge(code.size)
        prepare()
        var highest = -1L
        for (instruction in code) {
            instruction.opcode.operands.forEachIndexed { i, operand ->
                if (operand.type.isRegister) highest = maxOf(highest, instruction.operand(i))
            }
        }
        // The frame size is only a claim. A register that no instruction names is never written.
        charge(minOf(highest + 1, Int.MAX_VALUE.toLong()).toInt())
        flow(0, State(Array((highest + 1).toInt()) { Unknown }, HashMap()))
        while (true) {
            val block = work.poll() ?: break
            waiting.clear(block)
            run(block)
        }
        val found = ArrayList<HbcFact>()
        facts = found
        var block = starts.nextSetBit(0)
        while (block >= 0) {
            if (before[block] != null) run(block)
            block = starts.nextSetBit(block + 1)
        }
        return found
    }

    // ---- control flow ----------------------------------------------------------------------------------------------

    private fun indexOf(offset: Int): Int = code.binarySearch { it.offset.compareTo(offset) }

    private fun ruleOf(index: Int): HbcRule = rules[code[index].opcode.number]

    /** Blocks, the handler of each instruction, and which instructions lie on a way back. */
    private fun prepare() {
        handlerOf = IntArray(code.size) { -1 }
        // Hermes takes the first handler of the table that covers the instruction: each instruction is filled once.
        val nextFree = IntArray(code.size + 1) { it }
        fun free(from: Int): Int {
            var i = from
            while (nextFree[i] != i) {
                nextFree[i] = nextFree[nextFree[i]]
                i = nextFree[i]
            }
            return i
        }
        charge(handlers.size)
        starts.set(0)
        for (handler in handlers) {
            val end = indexOf(handler.end).let { if (it < 0) code.size else it }
            val target = indexOf(handler.target)
            starts.set(target)
            var i = free(indexOf(handler.start))
            while (i < end) {
                handlerOf[i] = target
                nextFree[i] = i + 1
                i = free(i)
            }
        }
        val ways = IntArray(code.size + 1)
        for (i in code.indices) {
            fun edge(target: Int) {
                if (target <= i) {
                    ways[target]++
                    ways[i + 1]--
                }
            }
            if (handlerOf[i] >= 0) edge(handlerOf[i])
            if (!endsBlock(i)) continue
            if (i + 1 < code.size) starts.set(i + 1)
            targets(i) {
                starts.set(it)
                edge(it)
            }
        }
        var open = 0
        for (i in code.indices) {
            open += ways[i]
            if (open > 0) repeats.set(i)
        }
    }

    private fun endsBlock(i: Int): Boolean = !goesOn(i) || code[i].opcode.operands.any { it.type.isAddress }

    private fun goesOn(i: Int): Boolean = when (ruleOf(i)) {
        HbcRule.JUMP, HbcRule.SWITCH, HbcRule.RETURN, HbcRule.THROW, HbcRule.STOP -> false
        HbcRule.CALL_BUILTIN -> code[i].operand(1) != throwTypeError
        else -> true
    }

    private inline fun targets(i: Int, visit: (Int) -> Unit) {
        val instruction = code[i]
        instruction.opcode.operands.forEachIndexed { n, operand ->
            if (operand.type.isAddress) visit(indexOf(instruction.target(n)))
        }
        charge(instruction.cases.size)
        for (case in instruction.cases) visit(indexOf(case.target))
    }

    /** Runs the block that starts at [block] and gives the state after it to the blocks that follow. */
    private fun run(block: Int) {
        val start = checkNotNull(before[block])
        // A block costs more than its instructions, also if it is a single jump.
        charge(BLOCK + start.registers.size + start.cells.size)
        val state = State(start.registers.copyOf(), HashMap(start.cells))
        state.expose()
        var i = block
        while (true) {
            charge(1)
            at = i
            val rule = ruleOf(i)
            if (rule.throws && handlerOf[i] >= 0) flow(handlerOf[i], state)
            step(rule, code[i], state)
            if (endsBlock(i)) break
            i++
            if (i >= code.size) return
            if (starts.get(i)) return flow(i, state)
        }
        if (goesOn(i) && i + 1 < code.size) flow(i + 1, state)
        if (ruleOf(i) == HbcRule.SAVE_GENERATOR) {
            // The generator gets its registers back later, after other code has run.
            state.disturb()
            targets(i) { flow(it, state) }
        } else {
            targets(i) { flow(it, state) }
        }
    }

    /** Joins [state] into the state before instruction [target]. */
    private fun flow(target: Int, state: State) {
        if (facts != null) return
        val live = live(state)
        charge(state.registers.sumOf { sizeOf(it) })
        val known = before[target]
        if (known == null) {
            val cells = HashMap<Int, Cell>()
            for (id in live) cells[id] = state.cells.getValue(id)
            before[target] = State(state.registers.copyOf(), cells)
            enqueue(target)
            return
        }
        val leaks = ArrayList<HbcValue>()
        var changed = false
        for (i in state.registers.indices) {
            val was = known.registers[i]
            val joined = join(was, state.registers[i], leaks)
            if (joined != was) {
                known.registers[i] = joined
                changed = true
            }
        }
        for (id in live) {
            val cell = state.cells.getValue(id)
            val was = known.cells[id]
            // Where only one side has the cell, the other mentions it nowhere.
            val joined = if (was == null) cell else join(was, cell, leaks)
            if (joined != was) {
                known.cells[id] = joined
                changed = true
            }
        }
        for (leak in leaks) {
            mentions(leak, all = false) { if (!known.cells.getValue(it).escaped) changed = true }
        }
        known.escape(leaks)
        // An escaped cell of one side may hold what only the other side put there.
        for (id in live) {
            val cell = known.cells.getValue(id)
            if (cell.escaped) contents(cell) { child ->
                if (!known.cells.getValue(child).escaped) {
                    changed = true
                    known.escape(Made(child))
                }
            }
        }
        if (changed) enqueue(target)
    }

    private fun enqueue(block: Int) {
        if (waiting.get(block)) return
        waiting.set(block)
        work += block
    }

    /** The cells that [state] still mentions. */
    private fun live(state: State): Set<Int> {
        val found = LinkedHashSet<Int>()
        val open = ArrayList<Int>()
        for (value in state.registers) mentions(value, all = true) { if (found.add(it)) open += it }
        while (open.isNotEmpty()) {
            val cell = state.cells.getValue(open.removeLast())
            charge(cell.size)
            for (value in cell.fields.values) mentions(value, all = true) { if (found.add(it)) open += it }
            (cell.parent as? HbcScope.Own)?.let { if (found.add(it.offset)) open += it.offset }
        }
        return found
    }

    // ---- values ----------------------------------------------------------------------------------------------------

    /**
     * The cells [value] leads to. With [all] also those it only has in its name: nothing can be changed through these,
     * but the name must not outlive the cell.
     */
    private fun mentions(value: HbcValue, all: Boolean, visit: (Int) -> Unit) {
        when (value) {
            is Made -> visit(value.offset)
            is HbcValue.Closure -> (value.scope as? HbcScope.Own)?.let { visit(it.offset) }
            is HbcValue.Environment -> (value.scope as? HbcScope.Own)?.let { visit(it.offset) }
            is OneOf -> for (one in value.values) mentions(one, all, visit)
            is HbcValue.Slot -> if (all) (value.scope as? HbcScope.Own)?.let { visit(it.offset) }
            is HbcValue.Path -> if (all) mentions(value.base, true, visit)
            else -> Unit
        }
    }

    private fun contents(cell: Cell, visit: (Int) -> Unit) {
        for (value in cell.fields.values) mentions(value, all = false, visit)
        (cell.parent as? HbcScope.Own)?.let { visit(it.offset) }
    }

    private fun members(value: HbcValue): Collection<HbcValue> = if (value is OneOf) value.values else listOf(value)

    /** What is lost in [Unknown] is added to [leaks]. */
    private fun join(a: HbcValue, b: HbcValue, leaks: MutableList<HbcValue>): HbcValue {
        if (a === b || a == b) return a
        if (a != Unknown && b != Unknown) {
            val values = LinkedHashSet(members(a))
            values += members(b)
            charge(values.size)
            if (values.size <= MAX_VALUES) return OneOf(values)
        }
        if (a != Unknown) leaks += a
        if (b != Unknown) leaks += b
        return Unknown
    }

    private fun join(a: Cell, b: Cell, leaks: MutableList<HbcValue>): Cell {
        if (a === b || a == b) return a
        val escaped = a.escaped || b.escaped
        if (a.lost || b.lost) {
            leaks += a.fields.values
            leaks += b.fields.values
            return Cell(a.kind, complete = false, escaped = true, lost = true)
        }
        charge(a.size + b.size)
        val fields = LinkedHashMap<HbcKey, HbcValue>()
        var complete = a.complete && b.complete
        var elements = a.elements.takeIf { a.elements === b.elements }
        for (key in a.fields.keys + b.fields.keys) {
            // A field that only one side has is unknown: a path would say that nobody set it here.
            val value = join(a.get(key) ?: Unknown, b.get(key) ?: Unknown, leaks)
            if (fields.size < MAX_FIELDS) {
                fields[key] = value
            } else {
                leaks += value
                complete = false
                if (HbcObject.element(elements, key) != null) elements = null
            }
        }
        if (a.parent != b.parent) for (parent in listOfNotNull(a.parent, b.parent)) leaks += HbcValue.Environment(parent)
        return tidy(Cell(a.kind, fields, complete, elements, a.parent.takeIf { it == b.parent }, escaped))
    }

    /** One form for the same contents: an unknown field of an incomplete cell is the same as none. */
    private fun tidy(cell: Cell): Cell {
        if (cell.complete || cell.fields.values.none { it == Unknown }) return cell
        return cell.copy(
            fields = cell.fields.filter { it.value != Unknown || HbcObject.element(cell.elements, it.key) != null },
        )
    }

    /** Whether [value] names what instruction [id] made or gave. */
    private fun names(value: HbcValue, id: Int): Boolean = when (value) {
        is Made -> value.offset == id
        is HbcValue.Result -> value.offset == id
        is HbcValue.Environment -> names(value.scope, id)
        is HbcValue.Slot -> names(value.scope, id)
        is HbcValue.Closure -> names(value.scope, id)
        is HbcValue.Path -> names(value.base, id)
        is OneOf -> value.values.any { names(it, id) }
        else -> false
    }

    private fun names(scope: HbcScope?, id: Int): Boolean = scope is HbcScope.Own && scope.offset == id

    /** [value] without the names of what instruction [id] made or gave. A set is only built again if it has one. */
    private fun outdated(value: HbcValue, id: Int, leaks: MutableList<HbcValue>): HbcValue = when {
        !names(value, id) -> value
        value is HbcValue.Closure -> value.copy(scope = null)
        value is HbcValue.Path -> {
            val base = outdated(value.base, id, leaks)
            if (base == Unknown) Unknown else value.copy(base = base)
        }
        value is OneOf -> {
            val values = value.values.mapTo(LinkedHashSet()) { outdated(it, id, leaks) }
            when {
                Unknown in values -> Unknown.also { leaks += values }
                values.size == 1 -> values.single()
                else -> OneOf(values)
            }
        }
        else -> Unknown
    }

    /** The key that string [index] is, or null if it is too long to be compared. */
    private fun key(index: Int): HbcKey? = names.remember(index) {
        charge(1)
        val string = file.strings[index]
        if (string.length > MAX_NAME) return@remember null
        charge(string.length)
        val text = string.text()
        val number = if (text.length in 1..10 && text.all { it in '0'..'9' }) text.toLong() else -1
        if (number in 0..MAX_INDEX && number.toString() == text) return@remember HbcKey.Index(number)
        HbcKey.Name(texts.getOrPut(text) { text }, index)
    }

    private fun key(value: HbcValue): HbcKey? = when (value) {
        is HbcValue.Text -> key(value.string)
        is HbcValue.Number -> value.value.toLong().takeIf { it in 0..MAX_INDEX && it.toDouble() == value.value }
            ?.let { HbcKey.Index(it) }
        else -> null
    }

    private fun constant(instruction: HbcInstruction): HbcConstant? = constants.remember(instruction.offset) {
        literals.of(instruction).also { charge(literals.decoded) }
    }

    /** The name of property number [place] of the object that instruction [offset] made, if the literal gives it one. */
    private fun place(offset: Int, place: Long): HbcKey? {
        val literal = constants[offset] as? HbcConstant.ObjectOf ?: return null
        if (place >= literal.keys.size || fieldsOf(literal) == null) return null
        return key((literal.keys[place.toInt()] as HbcLiteral.Text).string)
    }

    /** The [size] fields of an object literal, of which [first] holds as many as a [Cell] may. */
    private class LiteralFields(val first: Map<HbcKey, HbcValue>, val size: Int)

    private val literalFields = java.util.IdentityHashMap<HbcConstant.ObjectOf, LiteralFields?>()

    /** Null if two keys are the same or one is no plain name: which value wins, and where it is, is then not clear. */
    private fun fieldsOf(literal: HbcConstant.ObjectOf): LiteralFields? = literalFields.remember(literal) {
        charge(literal.keys.size)
        val fields = LinkedHashMap<HbcKey, HbcValue>()
        // Not a set of keys: the file can choose 65,535 texts with one hash code. A hash set can order strings, not keys.
        val seen = HashSet<String>()
        literal.keys.forEachIndexed { i, name ->
            val key = (name as? HbcLiteral.Text)?.let { key(it.string) } as? HbcKey.Name ?: return@remember null
            if (key.text == "__proto__") return@remember null
            if (!seen.add(key.text)) return@remember null
            if (fields.size < MAX_FIELDS) fields[key] = HbcObject.value(literal.values[i])
        }
        LiteralFields(fields, seen.size)
    }

    // ---- instructions ----------------------------------------------------------------------------------------------

    /** Other JavaScript may run now, and an exception may come out of it. */
    private fun disturb(state: State) {
        state.disturb()
        if (handlerOf[at] >= 0) flow(handlerOf[at], state)
    }

    /** [key] is made into the name of a property: if it can be an object, its `toString` runs. */
    private fun becomeName(key: HbcValue, state: State) {
        val plain = members(key).all {
            it is HbcValue.Text || it is HbcValue.Number || it is HbcValue.Bool || it == HbcValue.Null || it == HbcValue.Undefined
        }
        if (plain) return
        state.escape(key)
        disturb(state)
    }

    private fun step(rule: HbcRule, instruction: HbcInstruction, state: State) {
        val registers = state.registers
        fun number(i: Int): Long = instruction.operand(i)
        fun value(i: Int): HbcValue = registers[number(i).toInt()]
        fun put(i: Int, value: HbcValue) {
            registers[number(i).toInt()] = value
        }
        fun name(i: Int): HbcKey? = key(number(i).toInt())
        fun last(): Int = instruction.opcode.operands.size - 1
        val offset = instruction.offset

        /** Every register operand from [from] on escapes. */
        fun escapeOperands(from: Int) {
            for (i in from..last()) if (instruction.opcode.operands[i].type.isRegister) state.escape(value(i))
        }

        fun create(i: Int, cell: Cell) {
            // What the register held is gone, so it does not keep an older object alive.
            put(i, Unknown)
            state.create(offset, cell)
            put(i, if (cell.kind == Kind.SCOPE) HbcValue.Environment(HbcScope.Own(offset)) else Made(offset))
        }

        fun scope(parent: HbcScope?) {
            facts?.add(HbcFact.Scope(offset, parent))
            create(0, Cell(Kind.SCOPE, parent = parent))
        }

        fun child(i: Int, environment: Int, function: Int) {
            val scope = scopeOf(value(environment))
            facts?.add(HbcFact.Child(offset, number(function).toInt(), scope))
            state.escape(value(environment))
            put(i, HbcValue.Closure(number(function).toInt(), scope))
        }
        when (rule) {
            HbcRule.NOTHING, HbcRule.JUMP, HbcRule.STOP, HbcRule.SWITCH, HbcRule.SAVE_GENERATOR -> Unit
            HbcRule.UNKNOWN, HbcRule.OTHER_CONSTANT, HbcRule.CATCH -> put(0, Unknown)
            HbcRule.COMPUTE -> {
                escapeOperands(1)
                disturb(state)
                put(0, Unknown)
            }
            HbcRule.COMPUTE_JUMP -> {
                escapeOperands(1)
                disturb(state)
            }
            HbcRule.NONE, HbcRule.EVAL -> {
                escapeOperands(0)
                if (rule == HbcRule.EVAL) {
                    charge(registers.size + state.cells.size)
                    state.escape(registers.asList())
                    state.escape(state.cells.keys.map { Made(it) })
                }
                for (i in 0..last()) if (instruction.opcode.operands[i].type.isRegister) put(i, Unknown)
                disturb(state)
            }
            HbcRule.RESUME_GENERATOR -> {
                put(0, Unknown)
                put(1, Unknown)
                disturb(state)
            }

            HbcRule.MOV, HbcRule.CHECKED_MOV -> put(0, value(1))
            HbcRule.PARAM -> put(0, HbcValue.Param(number(1)))
            HbcRule.INTEGER -> put(0, HbcValue.Number(number(1).toDouble()))
            HbcRule.DOUBLE -> put(0, HbcValue.Number(Double.fromBits(number(1))))
            HbcRule.ZERO -> put(0, HbcValue.Number(0.0))
            HbcRule.TEXT -> put(0, HbcValue.Text(number(1).toInt()))
            HbcRule.UNDEFINED -> put(0, HbcValue.Undefined)
            HbcRule.NULL -> put(0, HbcValue.Null)
            HbcRule.TRUE -> put(0, HbcValue.Bool(true))
            HbcRule.FALSE -> put(0, HbcValue.Bool(false))
            HbcRule.THIS -> put(0, HbcValue.Param(0))
            HbcRule.COERCE_THIS -> {
                val self = value(1)
                if (self != HbcValue.Param(0)) state.escape(self)
                put(0, if (self == HbcValue.Param(0)) self else Unknown)
            }
            HbcRule.GLOBAL -> put(0, HbcValue.Global)
            HbcRule.NEGATE -> {
                val from = value(1)
                if (from is HbcValue.Number) {
                    put(0, HbcValue.Number(-from.value))
                } else {
                    state.escape(from)
                    disturb(state)
                    put(0, Unknown)
                }
            }

            HbcRule.FUNCTION_SCOPE -> scope(HbcScope.Up(0))
            HbcRule.TOP_SCOPE -> scope(HbcScope.None)
            HbcRule.INNER_SCOPE -> {
                val parent = value(1)
                // An environment whose parent is not clear could still lead to one made here.
                if (parent !is HbcValue.Environment) state.escape(parent)
                scope(scopeOf(parent))
            }
            HbcRule.PARENT_SCOPE -> put(0, HbcValue.Environment(HbcScope.Up(number(1).toInt())))
            HbcRule.OUTER_SCOPE -> put(0, outer(value(1), number(2).toInt(), state))
            HbcRule.CLOSURE_SCOPE -> {
                val scope = (value(1) as? HbcValue.Closure)?.scope
                put(0, environment(scope))
            }
            HbcRule.STORE_SLOT -> store(value(0), number(1).toInt(), value(2), state)
            HbcRule.LOAD_SLOT -> put(0, load(value(1), number(2).toInt(), state))

            HbcRule.CLOSURE -> child(0, 1, 2)
            HbcRule.GENERATOR -> {
                child(0, 1, 2)
                put(0, Unknown)
            }
            HbcRule.BASE_CLASS -> {
                child(0, 2, 3)
                create(1, Cell(Kind.OBJECT, complete = false, escaped = true, lost = true))
            }
            HbcRule.DERIVED_CLASS -> {
                state.escape(value(3))
                disturb(state)
                child(0, 2, 4)
                create(1, Cell(Kind.OBJECT, complete = false, escaped = true, lost = true))
            }

            HbcRule.OBJECT -> create(0, Cell(Kind.OBJECT))
            HbcRule.OBJECT_WITH_PARENT -> {
                // The parent may have a setter, which gets the object.
                state.escape(value(1))
                create(0, Cell(Kind.OBJECT, complete = false, escaped = true, lost = true))
            }
            HbcRule.OBJECT_LITERAL -> {
                val fields = (constant(instruction) as? HbcConstant.ObjectOf)?.let { fieldsOf(it) }
                val some = fields?.first.orEmpty()
                charge(some.size)
                create(0, tidy(Cell(Kind.OBJECT, some, complete = fields != null && fields.size <= MAX_FIELDS)))
            }
            HbcRule.ARRAY -> create(0, Cell(Kind.ARRAY))
            HbcRule.ARRAY_LITERAL -> {
                val elements = (constant(instruction) as? HbcConstant.ArrayOf)?.elements
                create(0, Cell(Kind.ARRAY, complete = elements != null, elements = elements))
            }

            HbcRule.GET_NAME -> put(0, read(value(1), name(3), null, state))
            HbcRule.GET_NAME_RECEIVER -> put(0, read(value(1), name(4), value(3), state))
            HbcRule.GET_VALUE -> {
                state.escape(value(2))
                put(0, read(value(1), key(value(2)), null, state))
            }
            HbcRule.GET_VALUE_RECEIVER -> {
                state.escape(value(2))
                put(0, read(value(1), key(value(2)), value(3), state))
            }
            HbcRule.GET_INDEX -> put(0, read(value(1), HbcKey.Index(number(2)), null, state))
            HbcRule.GET_PLACE -> {
                val base = value(1)
                put(0, read(base, (base as? Made)?.let { place(it.offset, number(2)) }, null, state))
            }

            HbcRule.PUT_NAME -> write(value(0), name(3), value(1), state)
            HbcRule.PUT_NEW_NAME -> write(value(0), name(2), value(1), state)
            HbcRule.PUT_INDEX -> write(value(0), HbcKey.Index(number(2)), value(1), state)
            HbcRule.PUT_PLACE -> {
                val base = value(0)
                write(base, (base as? Made)?.let { place(it.offset, number(2)) }, value(1), state)
            }
            HbcRule.DEFINE_VALUE -> {
                becomeName(value(2), state)
                write(value(0), key(value(2)), value(1), state)
            }
            HbcRule.PUT_VALUE -> {
                becomeName(value(1), state)
                write(value(0), key(value(1)), value(2), state)
            }
            HbcRule.PUT_VALUE_RECEIVER -> {
                // It looks for a setter in one object and writes to the other: neither is the target for certain.
                escapeOperands(0)
                write(Unknown, key(value(1)), value(2), state)
            }
            HbcRule.ACCESSORS -> {
                // From now on reading the object can run code that gets it.
                lose(value(0), state, isRead = false)
                escapeOperands(0)
                write(value(0), key(value(1)), Unknown, state)
                disturb(state)
            }
            HbcRule.DELETE_NAME, HbcRule.DELETE_VALUE -> {
                // The other properties change places, so no place of the literal means anything any more.
                lose(value(1), state, isRead = false)
                escapeOperands(1)
                write(value(1), if (rule == HbcRule.DELETE_NAME) name(2) else key(value(2)), Unknown, state)
                disturb(state)
                put(0, Unknown)
            }

            HbcRule.CALL_FRAME, HbcRule.CONSTRUCT_FRAME -> {
                val kind = if (rule == HbcRule.CALL_FRAME) HbcCallKind.CALL else HbcCallKind.CONSTRUCT
                put(0, call(kind, value(1), -1, onFrame(number(2), state), number(2), state))
            }
            HbcRule.CALL_REGISTERS -> {
                val arguments = (2..last()).map { value(it) }
                put(0, call(HbcCallKind.CALL, value(1), -1, arguments, arguments.size.toLong(), state))
            }
            HbcRule.CALL_NEW_TARGET -> {
                state.escape(value(2))
                put(0, call(HbcCallKind.CONSTRUCT, value(1), -1, onFrame(number(3), state), number(3), state))
            }
            HbcRule.CALL_NEW_TARGET_LONG -> {
                state.escape(value(2))
                put(0, call(HbcCallKind.CONSTRUCT, value(1), -1, null, Long.MAX_VALUE, state))
            }
            HbcRule.CALL_REQUIRE -> {
                val arguments = listOf(HbcValue.Undefined, HbcValue.Number(number(2).toDouble()))
                put(0, call(HbcCallKind.CALL, value(1), -1, arguments, 2, state))
            }
            HbcRule.CALL_DIRECT -> {
                val callee = HbcValue.Closure(number(2).toInt(), null)
                put(0, call(HbcCallKind.CALL, callee, -1, onFrame(number(1), state), number(1), state))
            }
            HbcRule.CALL_BUILTIN -> {
                // Nobody writes `this` for a builtin: it is undefined.
                val arguments = onFrame(number(2), state)?.mapIndexed { i, value -> if (i == 0) HbcValue.Undefined else value }
                put(0, call(HbcCallKind.BUILTIN, Unknown, number(1).toInt(), arguments, number(2), state))
            }
            HbcRule.SELECT_OBJECT -> {
                // The result is Arg3 if it is an object, else `this`. The result of a `new` stands for what this gives.
                val made = value(2)
                val isNew = made is Made || made is HbcValue.Result && ruleOf(indexOf(made.offset)) in CONSTRUCTS
                state.escape(value(1))
                if (!isNew) state.escape(made)
                put(0, if (isNew) made else Unknown)
            }

            HbcRule.RETURN -> facts?.add(HbcFact.Return(offset, value(0), snapshot(listOf(value(0)), state)))
            HbcRule.THROW -> {
                state.escape(value(0))
                disturb(state)
            }
        }
    }

    /** The arguments of a call that lie at the end of the frame; null if there cannot be [count] of them. */
    private fun onFrame(count: Long, state: State): List<HbcValue>? {
        if (count > frame - reserved + 1L) return null
        charge(count.toInt())
        return List(count.toInt()) { i -> state.registers.getOrElse(frame - reserved - i) { Unknown } }
    }

    /** Gives the value of the call. [count] arguments are on the frame, or are put there by the call. */
    private fun call(
        kind: HbcCallKind,
        callee: HbcValue,
        builtin: Int,
        arguments: List<HbcValue>?,
        count: Long,
        state: State,
    ): HbcValue {
        val offset = code[at].offset
        facts?.add(HbcFact.Call(offset, kind, callee, builtin, arguments, snapshot(arguments.orEmpty() + callee, state)))
        val registers = state.registers
        state.escape(arguments ?: registers.asList())
        // The callee uses these registers for its own frame.
        val lowest = maxOf(frame - reserved - count + 1, 0L)
        for (i in lowest until registers.size.toLong()) registers[i.toInt()] = Unknown
        charge(maxOf(registers.size - lowest, 0L).toInt())
        disturb(state)
        if (repeats.get(at)) state.outdate(offset)
        return HbcValue.Result(offset)
    }

    /** The scope that a function or environment gets which is made in [environment]; null if it is not known. */
    private fun scopeOf(environment: HbcValue): HbcScope? = when (environment) {
        is HbcValue.Environment -> environment.scope
        HbcValue.Undefined -> HbcScope.None
        is HbcValue.Slot -> (environment.scope as? HbcScope.Up)?.let { HbcScope.Held(it.levels, environment.slot) }
        else -> null
    }

    private fun environment(scope: HbcScope?): HbcValue = when (scope) {
        null, HbcScope.None -> Unknown
        is HbcScope.Held ->
            if (scope.above == 0) HbcValue.Slot(HbcScope.Up(scope.levels), scope.slot) else HbcValue.Environment(scope)
        is HbcScope.Own, is HbcScope.Up -> HbcValue.Environment(scope)
    }

    /** The environment [levels] above [from]. */
    private fun outer(from: HbcValue, levels: Int, state: State): HbcValue {
        var scope = scopeOf(from).takeUnless { it == HbcScope.None }
        if (scope == null) {
            state.escape(from)
            return Unknown
        }
        for (i in 0 until levels) {
            charge(1)
            scope = when (scope) {
                is HbcScope.Up -> return HbcValue.Environment(HbcScope.Up(scope.levels + levels - i))
                is HbcScope.Own -> state.cells.getValue(scope.offset).parent
                is HbcScope.Held -> return environment(scope.copy(above = scope.above + levels - i))
                HbcScope.None, null -> return Unknown
            }
        }
        return environment(scope)
    }

    private fun load(environment: HbcValue, slot: Int, state: State): HbcValue {
        var found: HbcValue? = null
        val leaks = ArrayList<HbcValue>()
        for (one in members(environment)) {
            val scope = scopeOf(one)
            val value = when (scope) {
                // The name says no more than Unknown does about what the variable holds.
                is HbcScope.Own -> state.cells.getValue(scope.offset).get(HbcKey.Index(slot.toLong()))
                    ?.takeIf { it != Unknown } ?: HbcValue.Slot(scope, slot)
                is HbcScope.Up, is HbcScope.Held -> HbcValue.Slot(scope, slot)
                HbcScope.None, null -> Unknown
            }
            // Comparing two values looks at all of both, also when they are equal.
            charge(sizeOf(value))
            found = found?.let { join(it, value, leaks) } ?: value
        }
        state.escape(leaks)
        return found ?: Unknown
    }

    private fun store(environment: HbcValue, slot: Int, value: HbcValue, state: State) {
        val scope = scopeOf(environment).takeUnless { it == HbcScope.None }
        facts?.add(HbcFact.SlotWrite(code[at].offset, scope, slot, value, snapshot(listOf(value), state)))
        if (scope is HbcScope.Own) return state.set(scope.offset, HbcKey.Index(slot.toLong()), value)
        state.escape(value)
        if (scope is HbcScope.Up) return
        for (one in members(environment)) {
            val own = (one as? HbcValue.Environment)?.scope as? HbcScope.Own ?: continue
            state.blur(own.offset, HbcKey.Index(slot.toLong()))
        }
        // It can be any environment that was lost sight of, or that was put into a variable of another function.
        state.disturb()
    }

    /** What reading [key], or a property that is not known, from [base] gives. A getter would get [receiver]. */
    private fun read(base: HbcValue, key: HbcKey?, receiver: HbcValue?, state: State): HbcValue {
        var found: HbcValue? = null
        var foreign = false
        if (key == null) lose(base, state, isRead = true)
        val leaks = ArrayList<HbcValue>()
        for (one in members(base)) {
            val cell = (one as? Made)?.let { state.cells.getValue(it.offset) }
            val value = when {
                // Reading from these throws, so nothing comes from them.
                one == HbcValue.Null || one == HbcValue.Undefined -> continue
                cell != null && !cell.lost -> {
                    if (key == null) leaks += cell.fields.values
                    if (key == null || key is HbcKey.Name && key.text == "__proto__") Unknown else cell.get(key) ?: path(one, key)
                }
                else -> {
                    foreign = true
                    if (cell != null || key == null || one == Unknown || one is HbcValue.Environment) Unknown else path(one, key)
                }
            }
            // Comparing two values looks at all of both, also when they are equal.
            charge(sizeOf(value))
            found = found?.let { join(it, value, leaks) } ?: value
        }
        state.escape(leaks)
        if (foreign || key == null) {
            receiver?.let { state.escape(it) }
            disturb(state)
        }
        return found ?: Unknown
    }

    private fun path(base: HbcValue, key: HbcKey): HbcValue = when {
        base !is HbcValue.Path -> HbcValue.Path(base, listOf(key))
        base.keys.size < MAX_PATH -> HbcValue.Path(base.base, base.keys + key)
        else -> Unknown
    }

    private fun write(base: HbcValue, key: HbcKey?, value: HbcValue, state: State) {
        val targets = members(base)
        val cells = targets.map { (it as? Made)?.let { made -> state.cells.getValue(made.offset) } }
        if (cells.any { it == null || it.escaped }) {
            facts?.add(HbcFact.PropertyWrite(code[at].offset, base, key, value, snapshot(listOf(base, value), state)))
        } else if (key == null) {
            lose(value, state, isRead = true)
        }
        if (key == null || key is HbcKey.Name && key.text == "__proto__") lose(base, state, isRead = false)
        val single = targets.size == 1
        if (!single || key == null) state.escape(value)
        if (key is HbcKey.Name && key.text == "__proto__") {
            // The new prototype may have setters, which get the object with every later write.
            state.escape(base)
            state.escape(value)
            return disturb(state)
        }
        for (one in targets) {
            if (one !is Made || state.cells.getValue(one.offset).lost) continue
            when {
                key == null -> state.clear(one.offset)
                single -> state.set(one.offset, key, value)
                else -> state.blur(one.offset, key)
            }
        }
        if (cells.any { it == null || it.lost }) {
            state.escape(value)
            disturb(state)
        }
    }

    /** Adds a [HbcFact.Lost] if [value] names something; with [isRead] false only objects made here count. */
    private fun lose(value: HbcValue, state: State, isRead: Boolean) {
        val facts = facts ?: return
        val lost = members(value).filterTo(LinkedHashSet()) { one ->
            when (one) {
                is Made -> state.cells.getValue(one.offset).let { !it.escaped && it.fields.isNotEmpty() }
                is HbcValue.Slot, is HbcValue.Path, is HbcValue.Result -> isRead
                else -> false
            }
        }
        if (lost.isEmpty()) return
        charge(lost.size)
        val one = lost.singleOrNull() ?: OneOf(lost)
        facts.add(HbcFact.Lost(code[at].offset, one, snapshot(listOf(one), state)))
    }

    /** The contents of the objects [values] name, and of those in their fields, three levels in all. */
    private fun snapshot(values: List<HbcValue>, state: State): Map<Int, HbcObject> {
        if (facts == null) return emptyMap()
        val found = LinkedHashMap<Int, HbcObject>()
        var level = values
        for (depth in 1..SNAPSHOT_LEVELS) {
            val next = ArrayList<HbcValue>()
            for (value in level) for (one in members(value)) {
                if (one !is Made || one.offset in found) continue
                val cell = state.cells.getValue(one.offset)
                charge(cell.size)
                found[one.offset] = HbcObject(cell.fields, cell.complete, cell.elements.orEmpty())
                next += cell.fields.values
            }
            level = next
        }
        return found
    }

    /** Like `getOrPut`, which makes a null again each time. */
    private inline fun <K, V> MutableMap<K, V>.remember(key: K, make: () -> V): V {
        if (key in this) return getValue(key)
        return make().also { put(key, it) }
    }

    private companion object {
        val CONSTRUCTS = setOf(HbcRule.CONSTRUCT_FRAME, HbcRule.CALL_NEW_TARGET, HbcRule.CALL_NEW_TARGET_LONG)
        const val BLOCK = 16
        const val MAX_VALUES = 16
        const val MAX_FIELDS = 64
        const val MAX_PATH = 8
        const val MAX_NAME = 1024
        const val SNAPSHOT_LEVELS = 3
        const val MAX_INDEX = 4_294_967_294L

        /** The steps to look at [value]: one for each value of a set, and one for each name of a path. */
        fun sizeOf(value: HbcValue): Int = when (value) {
            is OneOf -> value.values.sumOf { sizeOf(it) }
            is HbcValue.Path -> 1 + value.keys.size
            else -> 1
        }

        val HbcOperandType.isRegister: Boolean get() = this == HbcOperandType.REG8 || this == HbcOperandType.REG32
        val HbcOperandType.isAddress: Boolean get() = this == HbcOperandType.ADDR8 || this == HbcOperandType.ADDR32
    }
}
