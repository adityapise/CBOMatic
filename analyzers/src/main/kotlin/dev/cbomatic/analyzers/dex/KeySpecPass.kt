package dev.cbomatic.analyzers.dex

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
import dev.cbomatic.analyzers.dex.sinks.SinkTable
import dev.cbomatic.api.ArgValue
import java.util.TreeSet

/**
 * Every key spec and int that can reach the first parameter of a key size call (F02g), inside one method.
 * [CallSite.argOrigins] is straight-line, so the last write to a register wins there; here a join keeps every value, and
 * an unknown value never removes a known one. It follows moves, casts, branches, switches and exception edges of
 * [tracker]; any other write makes a register unknown.
 */
internal class KeySpecPass(private val tracker: ConstantTracker, private val calls: Map<Int, ResolvedCall>) {
    private sealed interface Thing

    /** A spec or a `BigInteger` whose `<init>` has not run yet. */
    private data class Fresh(val id: Int) : Thing

    /** An object made by the `<init>` or `build()` call at [call]. */
    private data class Made(val call: Int) : Thing

    private data class Num(val value: Long) : Thing

    /** What a register may hold; [open] = also something not known here. */
    private data class V(val things: Set<Thing>, val open: Boolean)

    private data class State(val regs: List<V>, val result: V)

    private val insns = tracker.insns

    /** Things merged and not yet charged to the step budget; [spent] = the budget ran out in a join. */
    private var merged = 0
    private var spent = false

    /** Only a `KeyFactory` of this method can put a constant key into `Cipher` or `Signature` (F02c). */
    private val makesKeys = insns.any { isKeyFactory(method(it)) }

    /** Target invoke index → the parameter that is followed. */
    private val targets: Map<Int, Int> = insns.indices.mapNotNull { i -> followed(method(insns[i]))?.let { i to it } }.toMap()

    /** What every target call gets when the pass cannot tell (fail closed). */
    fun unknown(): Map<Int, ArgSet> = targets.mapValues { ArgSet.UNKNOWN }

    /** Target invoke index → what its followed parameter may hold; null when the step budget ran out. */
    fun run(): Map<Int, ArgSet>? {
        if (targets.isEmpty()) return emptyMap()
        val pre = fixpoint() ?: return null
        val out = HashMap<Int, ArgSet>()
        for ((i, parameter) in targets) {
            val s = pre[i] ?: continue
            val m = method(insns[i])!!
            // Position 0 is the receiver.
            val v = tracker.firsts(tracker.registers(insns[i]), m, false).getOrNull(parameter + 1)?.let { s.regs.getOrNull(it) } ?: UNKNOWN
            out[i] = ArgSet(
                v.things.filterIsInstance<Made>().map { it.call }.sorted(),
                v.things.filterIsInstance<Num>().map { it.value }.sorted(),
                v.open || v.things.any { it is Fresh },
            )
        }
        return out
    }

    private fun fixpoint(): Array<State?>? {
        val pre = arrayOfNulls<State>(insns.size)
        pre[0] = State(List(tracker.registerCount) { UNKNOWN }, UNKNOWN)
        val work = TreeSet<Int>().apply { add(0) }
        val handlers = tracker.handlerEdges()
        fun flow(to: Int, s: State) {
            val old = pre[to]
            val joined = if (old == null) s else State(s.regs.indices.map { join(old.regs[it], s.regs[it]) }, join(old.result, s.result))
            if (old != joined) {
                pre[to] = joined
                work += to
            }
        }
        while (work.isNotEmpty()) {
            val i = work.pollFirst()!!
            if (!tracker.onStep()) return null
            val s = pre[i]!!
            val out = transfer(i, s)
            tracker.successors(i).forEach { flow(it, out) }
            // Many catch types may name one handler; it is one edge.
            handlers[i].orEmpty().distinct().forEach { flow(it, State(s.regs, UNKNOWN)) }
            if (spent) return null
        }
        return pre
    }

    /** The union, charged to the step budget: one step per [MAX_THINGS] things merged. */
    private fun join(a: V, b: V): V {
        if (a === b || a.things.containsAll(b.things) && (a.open || !b.open)) return a
        val all = a.things + b.things
        merged += all.size
        while (merged >= MAX_THINGS) {
            merged -= MAX_THINGS
            if (!tracker.onStep()) spent = true
        }
        if (all.size <= MAX_THINGS) return V(all, a.open || b.open)
        return V(all.sortedWith(order).take(MAX_THINGS).toSet(), true)
    }

    /** What the limit keeps: sizes below 2048 first (the smallest), then what has no readable size, then the rest. */
    private val order = compareBy<Thing>({ rank(size(it)) }, { size(it) ?: 0L }, { if (it is Num) 0 else if (it is Made) 1 else 2 }, {
        when (it) {
            is Num -> it.value
            is Made -> it.call.toLong()
            is Fresh -> it.id.toLong()
        }
    })

    private fun rank(size: Long?): Int = when {
        size == null -> 1
        size < WEAK_BELOW -> 0
        else -> 2
    }

    /** The smallest size [t] may stand for, or null when none can be read. */
    private fun size(t: Thing): Long? = when (t) {
        is Num -> t.value.takeIf { it > 0 }
        is Made -> when (val v = calls[t.call]?.args?.getOrNull(1)) {
            is ArgValue.Const -> v.v.toLongOrNull()
            is ArgValue.Possible -> v.values.mapNotNull { it.v.toLongOrNull()?.takeIf { n -> n > 0 } }.minOrNull()
            else -> null
        }?.takeIf { it > 0 }
        is Fresh -> null
    }

    private fun transfer(i: Int, s: State): State {
        val insn = insns[i]
        val op = insn.opcode
        val regs = s.regs.toMutableList()
        var result = UNKNOWN
        fun set(r: Int, v: V) {
            if (r < regs.size) regs[r] = v
            if (op.setsWideRegister() && r + 1 < regs.size) regs[r + 1] = UNKNOWN
        }
        val a = (insn as? OneRegisterInstruction)?.registerA
        when {
            op in ConstantTracker.MOVES && insn is TwoRegisterInstruction -> set(insn.registerA, s.regs[insn.registerB])
            op == Opcode.MOVE_RESULT_OBJECT && a != null -> set(a, s.result)
            op == Opcode.CHECK_CAST -> Unit
            op in INT_CONSTS && a != null -> set(a, known(Num((insn as NarrowLiteralInstruction).narrowLiteral.toLong())))
            op == Opcode.NEW_INSTANCE && a != null -> {
                // The object this instruction made in an earlier round of a loop is another one.
                for (r in regs.indices) if (Fresh(i) in regs[r].things) regs[r] = V(regs[r].things - Fresh(i), true)
                val type = ((insn as ReferenceInstruction).reference as TypeReference).type
                set(a, if (type in MADE_TYPES) known(Fresh(i)) else UNKNOWN)
            }
            op.name.startsWith("invoke") -> result = invoke(i, insn, s, regs)
            a != null && op.setsRegister() -> set(a, UNKNOWN)
        }
        return State(regs, result)
    }

    private fun invoke(i: Int, insn: Instruction, s: State, regs: MutableList<V>): V {
        val m = method(insn) ?: return UNKNOWN
        val first = tracker.registers(insn).firstOrNull()?.let { s.regs.getOrNull(it) } ?: UNKNOWN
        return when {
            (m.definingClass == SinkTable.KGPS_BUILDER || m.definingClass == SinkTable.KPGS_OLD_BUILDER) && m.name == "build" -> known(Made(i))
            m.definingClass == OBJECTS && m.name == "requireNonNull" -> first
            isKeyFactory(m) || m.definingClass in SinkTable.DECODERS && m.name == "decode" -> known(Made(i))
            m.name == "<init>" -> {
                val fresh = first.things.singleOrNull() as? Fresh
                if (fresh != null && !first.open) {
                    for (r in regs.indices) if (fresh in regs[r].things) regs[r] = V(regs[r].things - fresh + Made(i), regs[r].open)
                }
                UNKNOWN
            }
            else -> UNKNOWN
        }
    }

    private fun known(t: Thing) = V(setOf(t), false)

    private fun method(insn: Instruction): MethodReference? =
        if (insn.opcode.name.startsWith("invoke")) reference(insn) as? MethodReference else null

    private fun isKeyFactory(m: MethodReference?): Boolean =
        m != null && m.definingClass == SinkTable.KEY_FACTORY && (m.name == "generatePublic" || m.name == "generatePrivate")

    /** The position of the parameter of [m] that the rules need, or null when [m] is no target. */
    private fun followed(m: MethodReference?): Int? {
        if (m == null || m.parameterTypes.isEmpty()) return null
        val first = 0.takeIf {
            when (m.definingClass) {
                SinkTable.KPG -> m.name == "initialize"
                SinkTable.KEYGEN -> m.name == "init"
                SinkTable.KGPS_BUILDER, SinkTable.KPGS_OLD_BUILDER -> m.name == "setAlgorithmParameterSpec" || m.name == "setKeySize"
                SinkTable.RSA_GEN_SPEC, SinkTable.RSA_PUBLIC_SPEC, SinkTable.RSA_PRIVATE_SPEC, SinkTable.RSA_PRIVATE_CRT_SPEC,
                SinkTable.X509_SPEC, SinkTable.PKCS8_SPEC,
                -> m.name == "<init>"
                SinkTable.KEY_FACTORY -> isKeyFactory(m)
                SinkTable.SIGNATURE -> makesKeys && (m.name == "initSign" || m.name == "initVerify")
                else -> false
            }
        }
        // `Cipher.init(mode, key, ..)`: the key is the second parameter.
        return first ?: 1.takeIf { makesKeys && m.definingClass == SinkTable.CIPHER && m.name == "init" && m.parameterTypes.size >= 2 }
    }

    private companion object {
        const val MAX_THINGS = 16
        const val WEAK_BELOW = 2048L
        const val OBJECTS = "Ljava/util/Objects;"
        /** Types whose `<init>` call is followed to the register that gets the object. */
        val MADE_TYPES = setOf(
            SinkTable.RSA_GEN_SPEC, SinkTable.EC_GEN_SPEC, SinkTable.BIG_INTEGER,
            SinkTable.RSA_PUBLIC_SPEC, SinkTable.RSA_PRIVATE_SPEC, SinkTable.RSA_PRIVATE_CRT_SPEC,
            SinkTable.X509_SPEC, SinkTable.PKCS8_SPEC,
        )
        val INT_CONSTS = setOf(Opcode.CONST_4, Opcode.CONST_16, Opcode.CONST, Opcode.CONST_HIGH16)
        val UNKNOWN = V(emptySet(), true)
    }
}
