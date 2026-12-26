package dev.cbomatic.analyzers.dex

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.SwitchPayload
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference

/**
 * An R8-merged lambda class (TRI01-1): R8 merges small lambda classes into one class whose constructor stores a class
 * id in the int field `$r8$classId` and whose methods pick the lambda body with a switch on it. A finding in one
 * branch belongs only to the sites that create the class with an id of that branch.
 */
public data class MergedLambda(
    /** The `<init>` parameter (0-based, receiver not counted) stored into `$r8$classId`, or null if none is. */
    val idParam: Int?,
    /** Per method symbol: code-unit offset of an invoke or `new-instance` → the ids whose branch reaches it. */
    val switches: Map<String, Map<Int, BranchIds>>,
) {
    /** The ids whose branch reaches [offset] of [symbol]; null when unknown (no switch, or outside every branch). */
    public fun idsAt(symbol: String?, offset: Long?): BranchIds? {
        if (symbol == null || offset == null) return null
        return switches[symbol]?.get(offset.toInt())
    }
}

/** The class ids of the branches that reach one instruction; [default] adds every id that is not one of [keys]. */
public data class BranchIds(val ids: Set<Int>, val default: Boolean, val keys: Set<Int>) {
    public fun matches(id: Int): Boolean = id in ids || (default && id !in keys)
}

/** Reads the `$r8$classId` constructor store and switches of a merged lambda class (TRI01-1). */
internal object MergedLambdas {
    const val FIELD: String = "\$r8\$classId"
    private const val STEP_BATCH = 1024L

    /** The declared parameter of a constructor that is stored into [FIELD] of [classType]. */
    fun idParam(classType: String, impl: MethodImplementation, params: List<String>): Int? {
        var reg = impl.registerCount - params.sumOf { width(it) }
        val byRegister = HashMap<Int, Int>()
        params.forEachIndexed { i, p ->
            byRegister[reg] = i
            reg += width(p)
        }
        val store = impl.instructions.firstOrNull { it.opcode == Opcode.IPUT && isIdField(it, classType) } ?: return null
        return byRegister[(store as TwoRegisterInstruction).registerA]
    }

    /**
     * The branches of the first switch on [FIELD] (read with `iget` into the switched register) in [impl]: a walk of
     * the control flow from every case target and from the default (fall-through) path, which never re-enters the
     * switch. Each walk step counts through [onSteps]. Null when the method has no such switch.
     */
    fun branches(classType: String, impl: MethodImplementation, onSteps: (Long) -> Unit): Map<Int, BranchIds>? {
        val insns = impl.instructions.toList()
        val address = IntArray(insns.size)
        var at = 0
        insns.forEachIndexed { i, insn ->
            address[i] = at
            at += insn.codeUnits
        }
        val switchAt = findSwitch(insns, classType) ?: return null
        val indexOf = HashMap<Int, Int>(insns.size * 2)
        address.forEachIndexed { i, a -> indexOf[a] = i }
        val payload = indexOf[address[switchAt] + (insns[switchAt] as OffsetInstruction).codeOffset]?.let { insns[it] } as? SwitchPayload ?: return null
        val cases = payload.switchElements.mapNotNull { e -> indexOf[address[switchAt] + e.offset]?.let { e.key to it } }
        val keys = cases.map { it.first }.toSortedSet()
        val body = MethodBody.of(impl)
        val handlers = Array(insns.size) { mutableListOf<Int>() }
        body.tries.forEach { t -> (t.start until minOf(t.end, insns.size)).forEach { i -> t.handlers.forEach { h -> handlers[i] += h.target } } }
        val ids = HashMap<Int, MutableSet<Int>>()
        val viaDefault = HashSet<Int>()
        var pending = 0L
        fun walk(start: Int, onReach: (Int) -> Unit) {
            val seen = BooleanArray(insns.size)
            seen[switchAt] = true
            val stack = ArrayDeque<Int>()
            stack.addLast(start)
            while (stack.isNotEmpty()) {
                val i = stack.removeLast()
                if (i !in insns.indices || seen[i]) continue
                seen[i] = true
                if (++pending == STEP_BATCH) {
                    onSteps(pending)
                    pending = 0
                }
                if (isLocation(insns[i])) onReach(address[i])
                val op = body.ops[i]
                when (op.kind) {
                    OpKind.RETURN_VOID, OpKind.RETURN, OpKind.THROW, OpKind.PAYLOAD -> Unit
                    OpKind.GOTO -> op.branches.forEach { stack.addLast(it) }
                    OpKind.IF, OpKind.SWITCH -> {
                        op.branches.forEach { stack.addLast(it) }
                        stack.addLast(i + 1)
                    }
                    else -> stack.addLast(i + 1)
                }
                handlers[i].forEach { stack.addLast(it) }
            }
        }
        for ((key, target) in cases) walk(target) { a -> ids.getOrPut(a) { sortedSetOf() } += key }
        walk(switchAt + 1) { a -> viaDefault += a }
        if (pending > 0) onSteps(pending)
        return (ids.keys + viaDefault).sorted().associateWith { a -> BranchIds(ids[a].orEmpty().toSortedSet(), a in viaDefault, keys) }
    }

    /**
     * Code-unit addresses that more than one path can reach: branch and switch targets and exception handlers. A
     * register constant is only trusted when no such address lies between its definition and its use.
     */
    fun joinPoints(impl: MethodImplementation): IntArray {
        val insns = impl.instructions.toList()
        val out = sortedSetOf<Int>()
        val payloadOf = HashMap<Int, Int>()
        var at = 0
        for (insn in insns) {
            val op = insn.opcode
            if (op.name.startsWith("goto") || op.name.startsWith("if-")) out += at + (insn as OffsetInstruction).codeOffset
            if (op == Opcode.PACKED_SWITCH || op == Opcode.SPARSE_SWITCH) payloadOf[at + (insn as OffsetInstruction).codeOffset] = at
            at += insn.codeUnits
        }
        at = 0
        for (insn in insns) {
            val switchAddress = payloadOf[at]
            if (switchAddress != null && insn is SwitchPayload) insn.switchElements.forEach { out += switchAddress + it.offset }
            at += insn.codeUnits
        }
        impl.tryBlocks.forEach { t -> t.exceptionHandlers.forEach { out += it.handlerCodeAddress } }
        return out.toIntArray()
    }

    private fun findSwitch(insns: List<Instruction>, classType: String): Int? {
        var idRegister: Int? = null
        insns.forEachIndexed { i, insn ->
            val op = insn.opcode
            if (op == Opcode.IGET && isIdField(insn, classType)) {
                idRegister = (insn as TwoRegisterInstruction).registerA
                return@forEachIndexed
            }
            val reg = idRegister ?: return@forEachIndexed
            if ((op == Opcode.PACKED_SWITCH || op == Opcode.SPARSE_SWITCH) && (insn as OneRegisterInstruction).registerA == reg) return i
            if (insn is OneRegisterInstruction && op.setsRegister() && (insn.registerA == reg || (op.setsWideRegister() && insn.registerA + 1 == reg))) idRegister = null
        }
        return null
    }

    private fun isLocation(insn: Instruction): Boolean = insn.opcode == Opcode.NEW_INSTANCE || insn.opcode.name.startsWith("invoke")

    private fun isIdField(insn: Instruction, classType: String): Boolean {
        val f = (insn as? ReferenceInstruction)?.reference as? FieldReference ?: return false
        return f.definingClass == classType && f.name == FIELD && f.type == "I"
    }

    private fun width(type: String): Int = if (type == "J" || type == "D") 2 else 1
}
