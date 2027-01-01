package dev.cbomatic.analyzers.hermes

/** The steps that are left for a file. */
internal class HbcBudget(private var left: Long) {
    private val all = left

    /** The steps taken, also the one that went over. */
    val used: Long get() = all - left

    class Over : Exception(null, null, false, false)

    fun charge(count: Int) {
        left -= count
        if (left < 0) throw Over()
    }
}

/**
 * Which function makes which, to which module each belongs, and the variables they share. A body that several functions
 * share is looked at once for each of them, because their scopes differ.
 *
 * [zones] gives the module function of each `__d` its number; -1 is no module, [SHARED] is one of several.
 */
internal class HbcScopes(
    private val bodies: Array<HbcBody>,
    private val global: Int,
    private val zones: IntArray,
    zoneCount: Int,
    private val budget: HbcBudget,
) {
    /** All writes to one captured variable. The first one that is not `undefined` is [value], of function [function]. */
    class Variable {
        var function = -1
        var value: HbcValue = HbcValue.Unknown
        var writes = 0

        /** Without `-O` the compiler first writes `undefined`. */
        var startsUndefined = false
    }

    private val size = bodies.size

    /** Functions that the global function leads to. The others never run, unless one that cannot be read makes them. */
    val reached = BooleanArray(size)

    /** Functions that more than one instruction makes. */
    val madeTwice = BooleanArray(size)
    private val order = IntArray(size)
    private var reachedCount = 0

    /** Of each function the zone it belongs to: that of the module that makes it, directly or not. */
    val owner = IntArray(size) { UNSET }

    /**
     * The scopes each function can be made in, by number: more than one if the compiler put a copy of a function into
     * another one, or into itself. [ANY] if they are not known, empty if there are none.
     */
    private val home = Array(size) { NONE }

    /** Of each function, the number of its first scope. The scopes of a function follow one another. */
    private val first = IntArray(size)
    private val scopeCount: Int

    /** Of each scope, by number, those it can lie in, like [home]. */
    private val parents: Array<IntArray>
    private val owners: IntArray

    private val variables = HashMap<Long, Variable>()

    /**
     * The scopes that a variable holds, by the key of the variable, like [home]: only for the numbers in [heldSlots],
     * to which some function writes a scope.
     */
    private val held = HashMap<Long, IntArray>()
    private val heldSlots = HashSet<Int>()
    private var heldLost = false

    /** Zones with a write to a variable that is not known. */
    private val unclear = BooleanArray(zoneCount)

    /** Zones with a function that could not be read. */
    private val unread = BooleanArray(zoneCount)
    private var allUnclear = false
    private var anyUnclear = false
    var anyUnread = false
        private set

    /** The functions that run, in an order that depends on the file alone. */
    fun functions(): Sequence<Int> = (0 until reachedCount).asSequence().map { order[it] }

    init {
        reach()
        own()
        var count = 0
        for (function in functions()) {
            budget.charge(SCOPE_COST * bodies[function].scopes.size)
            first[function] = count
            count += bodies[function].scopes.size
        }
        scopeCount = count
        parents = Array(count) { NONE }
        owners = IntArray(count)
        for (function in functions()) owners.fill(owner[function], first[function], first[function] + bodies[function].scopes.size)
        findHeld()
        place()
        if (heldSlots.isNotEmpty()) settle()
        for (function in functions()) write(function)
    }

    /** Finds the functions that run. */
    private fun reach() {
        val made = BooleanArray(size)
        reached[global] = true
        order[reachedCount++] = global
        var next = 0
        while (next < reachedCount) {
            val children = bodies[order[next++]].children
            budget.charge(1 + children.size)
            for (child in children) {
                if (made[child.function]) madeTwice[child.function] = true
                made[child.function] = true
                if (reached[child.function]) continue
                reached[child.function] = true
                order[reachedCount++] = child.function
            }
        }
    }

    /** Gives each function its owner. An owner changes at most once, to [SHARED], so this ends. */
    private fun own() {
        val open = ArrayDeque<Int>()
        fun give(function: Int, zone: Int) {
            val now = if (zones[function] != -1) zones[function] else zone
            val old = owner[function]
            if (old == now || old == SHARED) return
            owner[function] = if (old == UNSET) now else SHARED
            open += function
        }
        give(global, -1)
        while (open.isNotEmpty()) {
            val function = open.removeFirst()
            budget.charge(1 + bodies[function].children.size)
            for (child in bodies[function].children) give(child.function, owner[function])
        }
    }

    /**
     * Gives each function and scope the scopes it can lie in. Most are found in the first round, as a function comes
     * after one that makes it; the others are functions that make themselves. After [ROUNDS] what still changes is
     * [ANY], and that ends soon.
     */
    private fun place() {
        var round = 0
        do {
            var changed = false
            fun join(old: IntArray, more: IntArray): IntArray {
                if (more === ANY || old === ANY) return ANY.also { if (old !== ANY) changed = true }
                if (more.all { it in old }) return old
                changed = true
                val all = if (old.isEmpty()) more else (old + more).distinct().toIntArray()
                return if (all.size > MAX_HOMES || round >= ROUNDS) ANY else all
            }
            for (function in functions()) {
                val body = bodies[function]
                budget.charge(1)
                body.scopes.forEachIndexed { i, scope ->
                    val at = first[function] + i
                    budget.charge(cost(scope.parent))
                    parents[at] = join(parents[at], scopes(function, scope.parent))
                }
                for (child in body.children) {
                    budget.charge(cost(child.scope))
                    home[child.function] = join(home[child.function], scopes(function, child.scope))
                }
                if (heldSlots.isEmpty()) continue
                for (write in body.slotWrites) {
                    budget.charge(1)
                    if (write.slot !in heldSlots || write.value == HbcValue.Undefined) continue
                    budget.charge(cost(write.scope))
                    val scopes = scopes(function, write.scope)
                    // Which variable it is, is not known: [settle] looks for these.
                    if (scopes === ANY) continue
                    val value = write.value as? HbcValue.Environment
                    budget.charge(cost(value?.scope))
                    val more = scopes(function, value?.scope)
                    for (scope in scopes) {
                        val key = key(scope, write.slot)
                        val old = held[key] ?: NONE.also { budget.charge(VARIABLE_COST) }
                        held[key] = join(old, more)
                    }
                }
            }
            round++
        } while (changed)
    }

    /** Of the other variables nothing is said, also if they get a scope out of another variable. */
    private fun findHeld() {
        for (function in functions()) {
            budget.charge(1 + bodies[function].slotWrites.size)
            for (write in bodies[function].slotWrites) if (write.value is HbcValue.Environment) heldSlots += write.slot
        }
    }

    /**
     * A write to an unknown variable may have changed which scope a variable holds, and then more writes are unknown.
     * After [ROUNDS] no held scope is believed.
     */
    private fun settle() {
        var round = 0
        do {
            var changed = false
            for (function in functions()) {
                val body = bodies[function]
                val zone = owner[function]
                budget.charge(1)
                if (body.readable && body.slotWrites.isEmpty() || zone >= 0 && unclear[zone] || allUnclear) continue
                val isUnclear = !body.readable || body.slotWrites.any { write ->
                    budget.charge(cost(write.scope))
                    val value = write.value as? HbcValue.Environment
                    scopes(function, write.scope).let { it === ANY || it.isEmpty() } ||
                        value != null && scopes(function, value.scope).isEmpty()
                }
                if (!isUnclear || zone < 0 && zone != SHARED && anyUnclear) continue
                unclear(zone)
                changed = true
            }
            if (changed) {
                if (++round >= ROUNDS) heldLost = true
                place()
            }
        } while (changed)
    }

    /** The numbers of the scopes that [scope] can be in [function]; [ANY] if they are not known. */
    private fun scopes(function: Int, scope: HbcScope?): IntArray = when (scope) {
        null -> ANY
        HbcScope.None -> NONE
        is HbcScope.Own -> {
            val i = bodies[function].scopes.binarySearch { it.offset.compareTo(scope.offset) }
            if (i < 0) ANY else intArrayOf(first[function] + i)
        }
        is HbcScope.Up -> up(home[function], scope.levels)
        is HbcScope.Held -> up(held(up(home[function], scope.levels), scope.slot), scope.above)
    }

    private fun held(scopes: IntArray, slot: Int): IntArray {
        if (scopes === ANY || heldLost || scopes.any { isUnclear(owners[it]) }) return ANY
        val all = scopes.map { held[key(it, slot)] ?: NONE }
        if (all.any { it === ANY }) return ANY
        val found = all.flatMap { it.asList() }.distinct().toIntArray()
        return if (found.size > MAX_HOMES) ANY else found
    }

    /** The steps it takes to find [scope]. */
    fun cost(scope: HbcScope?): Int = when (scope) {
        is HbcScope.Up -> 1 + minOf(scope.levels, MAX_LEVELS)
        is HbcScope.Held -> HELD_COST + minOf(scope.levels, MAX_LEVELS) + minOf(scope.above, MAX_LEVELS)
        else -> 1
    }

    private fun up(from: IntArray, levels: Int): IntArray {
        if (levels > MAX_LEVELS) return ANY
        var at = from
        repeat(levels) {
            if (at === ANY || at.isEmpty()) return at
            at = if (at.size == 1) {
                parents[at[0]]
            } else {
                val all = at.map { parents[it] }
                if (all.any { it === ANY }) return ANY
                all.flatMap { it.asList() }.distinct().toIntArray()
            }
            if (at.size > MAX_HOMES) return ANY
        }
        return at
    }

    private fun write(function: Int) {
        val body = bodies[function]
        val zone = owner[function]
        if (!body.readable) {
            anyUnread = true
            if (zone >= 0) unread[zone] = true
            unclear(zone)
        }
        for (write in body.slotWrites) {
            budget.charge(cost(write.scope))
            val scopes = scopes(function, write.scope)
            // A function that has no scope and writes to one is damaged, or misread.
            if (scopes === ANY || scopes.isEmpty()) {
                unclear(zone)
                continue
            }
            for (scope in scopes) write(function, scope, write)
        }
    }

    private fun write(function: Int, scope: Int, write: HbcBody.SlotWrite) {
        val variable = variables.getOrPut(key(scope, write.slot)) {
            budget.charge(VARIABLE_COST)
            Variable()
        }
        if (write.value == HbcValue.Undefined) {
            variable.startsUndefined = true
        } else if (variable.writes++ == 0) {
            variable.function = function
            variable.value = write.value
        }
    }

    private fun unclear(zone: Int) {
        anyUnclear = true
        if (zone >= 0) unclear[zone] = true
        if (zone == SHARED) allUnclear = true
    }

    private fun key(scope: Int, slot: Int): Long = (scope.toLong() shl 32) or (slot.toLong() and 0xffffffffL)

    /** Whether nothing is known of the variables of [zone]. Those of no module can be written by every function. */
    private fun isUnclear(zone: Int): Boolean = if (zone >= 0) allUnclear || unclear[zone] else anyUnclear

    /** Whether a function that could not be read may have got what belongs to [zone]. */
    fun isUnread(zone: Int): Boolean = allUnclear && anyUnread || unread[zone]

    /**
     * What variable [slot] of [scope] as [function] names it can be: one, or a few copies of it. Null if it is not clear
     * which, or what is written to one of them.
     */
    fun variables(function: Int, scope: HbcScope?, slot: Int): List<Variable>? {
        val scopes = scopes(function, scope)
        if (scopes === ANY || scopes.isEmpty() || scopes.any { isUnclear(owners[it]) }) return null
        return scopes.map { variables[key(it, slot)] ?: Variable() }
    }

    companion object {
        /** Made by several modules, or by a module and something else. */
        const val SHARED = -2
        private const val UNSET = -3
        private const val MAX_LEVELS = 1000
        private const val MAX_HOMES = 8
        private const val ROUNDS = 10

        /** Compared by identity: the scopes are not known. */
        private val ANY = intArrayOf(-1)
        private val NONE = IntArray(0)

        // These keep something for each function of a shared body: that costs memory, not only time.
        private const val SCOPE_COST = 5
        private const val HELD_COST = 20
        private const val VARIABLE_COST = 50
    }
}
