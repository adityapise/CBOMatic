package dev.cbomatic.analyzers.dex

import com.android.tools.smali.dexlib2.MethodHandleType
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.WideLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.ArrayPayload
import com.android.tools.smali.dexlib2.iface.instruction.SwitchPayload
import com.android.tools.smali.dexlib2.iface.reference.CallSiteReference
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
import com.android.tools.smali.dexlib2.iface.value.EncodedValue
import com.android.tools.smali.dexlib2.iface.value.StringEncodedValue
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.ModelOrder

/** A tracked constant. */
internal sealed interface K

internal data class KNum(val v: Long) : K

internal data class KStr(val s: String) : K

/** A heap object (array, `StringBuilder`, `String` under construction), named by its allocating instruction. */
internal data class KRef(val id: Int) : K

/** Abstract register value (Appendix C step 1): a set of at most 16 constants, or TOP. */
internal sealed interface Abs

/**
 * TOP; [dev] = the value comes from a device identifier (step 5); [tag] = what is known of it anyway (F02a): the
 * declared type says it is a private or public key, or it is the bytes of a text (`String.getBytes`).
 */
internal data class Top(val dev: Boolean, val tag: String? = null) : Abs

internal data class Vals(val set: Set<K>) : Abs

/** Heap contents. */
internal sealed interface H

/** Array elements: Long (primitive), String, or null for unknown. */
internal data class HArr(val type: String, val elems: List<Any?>) : H

internal data class HSb(val text: String) : H

/** An object made by `new-instance` and not yet initialised (String / StringBuilder). */
internal data class HNew(val type: String) : H

internal data class HTop(val dev: Boolean) : H

/** A static field's constant value: a scalar set, or an array snapshot (step 4). */
public class StaticValue internal constructor(internal val abs: Abs, internal val array: HArr?)

/** The referenced item; null when the instruction has none or an `invoke-custom` call site cannot be read. */
internal fun reference(insn: Instruction): Any? = try {
    (insn as? ReferenceInstruction)?.reference
} catch (e: RuntimeException) {
    if (insn.opcode != Opcode.INVOKE_CUSTOM && insn.opcode != Opcode.INVOKE_CUSTOM_RANGE) throw e
    null
}

/** What the tracker found for one invoke: positional arguments as [ArgValue] and their source markers. */
public data class ResolvedCall(val args: List<ArgValue>, val sources: List<String?>)

/**
 * The Appendix C constant-tracking pass for one method (rows 1–2 of §5.1.2): a forward worklist over the control-flow
 * graph (branches, switches, exception edges) to a fixpoint. [onStep] is called for every instruction transfer;
 * returning false stops the pass (per-method step budget), and [track] then returns null.
 */
public class ConstantTracker internal constructor(
    private val impl: MethodImplementation,
    private val statics: Map<String, StaticValue>,
    private val sinkOwners: Set<String>,
    private val callSiteGuard: CallSiteGuard = CallSiteGuard(),
    /** Declared parameter types of the method: they are its last registers. */
    private val parameters: List<String> = emptyList(),
    internal val onStep: () -> Boolean,
) {
    internal val insns: List<Instruction> = impl.instructions.toList()
    private val offsets = IntArray(insns.size)
    private val indexAt = HashMap<Int, Int>()

    init {
        var o = 0
        insns.forEachIndexed { i, insn ->
            offsets[i] = o
            indexAt[o] = i
            o += insn.codeUnits
        }
    }

    private class State(val regs: Array<Abs>, val heap: Map<Int, H>, val result: Abs?)

    /** Register count of the method, for a second pass over the same instructions ([KeySizePass]). */
    internal val registerCount: Int get() = impl.registerCount

    /** After [track]: `new-array` of `byte[]` (instruction index) → its length, when one constant length is known. */
    internal val byteArrayLengths = HashMap<Int, Int>()

    /** Invoke instruction index → resolved arguments; or null when the step budget ran out. */
    public fun track(): Map<Int, ResolvedCall>? = trackInternal(null)

    /** For `<clinit>`: the value stored by each `sput` (field key → values in order). */
    internal fun clinitStores(): Map<String, List<StaticValue>>? {
        val stores = LinkedHashMap<String, MutableList<StaticValue>>()
        return trackInternal(stores)?.let { stores }
    }

    private fun trackInternal(stores: MutableMap<String, MutableList<StaticValue>>?): Map<Int, ResolvedCall>? {
        if (insns.isEmpty()) return emptyMap()
        val pre = arrayOfNulls<State>(insns.size)
        pre[0] = State(entryRegisters(), emptyMap(), null)
        val work = java.util.TreeSet<Int>().apply { add(0) }
        val handlers = handlerEdges()
        while (work.isNotEmpty()) {
            val i = work.pollFirst()!!
            if (!onStep()) return null
            val s = pre[i]!!
            val out = transfer(i, s)
            for (t in successors(i) + handlers[i].orEmpty()) {
                val target = if (t in handlers[i].orEmpty()) State(s.regs.copyOf(), s.heap, null) else out
                val old = pre[t]
                val joined = if (old == null) target else join(old, target)
                if (old == null || !same(old, joined)) {
                    pre[t] = joined
                    work += t
                }
            }
        }
        val result = HashMap<Int, ResolvedCall>()
        insns.forEachIndexed { i, insn ->
            val s = pre[i] ?: return@forEachIndexed
            val ref = reference(insn)
            if (insn.opcode.name.startsWith("invoke") && ref is MethodReference) {
                result[i] = resolve(insn, ref, s)
            }
            if (insn.opcode == Opcode.NEW_ARRAY && ref is TypeReference && ref.type == "[B" && insn is TwoRegisterInstruction) {
                (single(s.regs[insn.registerB]) as? KNum)?.v?.takeIf { it in 0..MAX_ARRAY }?.let { byteArrayLengths[i] = it.toInt() }
            }
            if (stores != null && insn.opcode.name.startsWith("sput") && ref is FieldReference) {
                val v = s.regs[(insn as OneRegisterInstruction).registerA]
                val arr = (v as? Vals)?.set?.singleOrNull()?.let { (it as? KRef)?.let { r -> s.heap[r.id] as? HArr } }
                stores.getOrPut(fieldKey(ref)) { mutableListOf() } += StaticValue(if (arr != null) TOP else v, arr)
            }
        }
        return result
    }

    private fun entryRegisters(): Array<Abs> {
        val regs = Array<Abs>(impl.registerCount) { TOP }
        var r = impl.registerCount - parameters.sumOf { if (it == "J" || it == "D") 2 else 1 }
        for (p in parameters) {
            KEY_ROLES[p]?.let { if (r in regs.indices) regs[r] = Top(false, it) }
            r += if (p == "J" || p == "D") 2 else 1
        }
        return regs
    }

    // ---- control flow ----------------------------------------------------------------------------------------------

    private fun target(i: Int, delta: Int): Int? = indexAt[offsets[i] + delta]

    internal fun successors(i: Int): List<Int> {
        val insn = insns[i]
        val op = insn.opcode
        val next = if (i + 1 < insns.size) listOf(i + 1) else emptyList()
        return when {
            op == Opcode.GOTO || op == Opcode.GOTO_16 || op == Opcode.GOTO_32 -> listOfNotNull(target(i, (insn as OffsetInstruction).codeOffset))
            op.name.startsWith("if-") -> next + listOfNotNull(target(i, (insn as OffsetInstruction).codeOffset))
            op == Opcode.PACKED_SWITCH || op == Opcode.SPARSE_SWITCH -> {
                val payload = target(i, (insn as OffsetInstruction).codeOffset)?.let { insns[it] } as? SwitchPayload
                next + payload?.switchElements.orEmpty().mapNotNull { target(i, it.offset) }
            }
            op.name.startsWith("return") || op == Opcode.THROW -> emptyList()
            insn is ArrayPayload || insn is SwitchPayload -> emptyList()
            else -> next
        }
    }

    /** Every instruction inside a try range may jump to each of its handlers. */
    internal fun handlerEdges(): Map<Int, List<Int>> {
        val edges = HashMap<Int, MutableList<Int>>()
        for (t in impl.tryBlocks) {
            val start = t.startCodeAddress
            val end = start + t.codeUnitCount
            val targets = t.exceptionHandlers.mapNotNull { indexAt[it.handlerCodeAddress] }
            insns.indices.filter { offsets[it] in start until end }.forEach { edges.getOrPut(it) { mutableListOf() } += targets }
        }
        return edges
    }

    // ---- lattice ---------------------------------------------------------------------------------------------------

    private fun joinAbs(a: Abs, b: Abs): Abs = when {
        a == b -> a
        a is Top || b is Top -> Top((a as? Top)?.dev == true || (b as? Top)?.dev == true, joinTag(a, b))
        else -> vals((a as Vals).set + (b as Vals).set)
    }

    /** A tag holds only if it holds on both paths; a `null` key on one path does not change the role. */
    private fun joinTag(a: Abs, b: Abs): String? {
        fun tag(v: Abs, other: Abs) = when {
            v is Top -> v.tag
            (v as Vals).set.all { it == KNum(0) } -> (other as? Top)?.tag?.takeIf { it != TEXT_BYTES }
            else -> null
        }
        return tag(a, b)?.takeIf { it == tag(b, a) }
    }

    private fun joinH(a: H, b: H): H = when {
        a == b -> a
        a is HArr && b is HArr && a.type == b.type && a.elems.size == b.elems.size ->
            HArr(a.type, a.elems.indices.map { if (a.elems[it] == b.elems[it]) a.elems[it] else null })
        else -> HTop((a as? HTop)?.dev == true || (b as? HTop)?.dev == true)
    }

    private fun join(a: State, b: State): State {
        val regs = Array(a.regs.size) { joinAbs(a.regs[it], b.regs[it]) }
        val heap = HashMap(a.heap)
        for ((k, v) in b.heap) heap[k] = a.heap[k]?.let { joinH(it, v) } ?: v
        return State(regs, heap, null)
    }

    private fun same(a: State, b: State) = a.regs.contentEquals(b.regs) && a.heap == b.heap

    // ---- transfer --------------------------------------------------------------------------------------------------

    private fun transfer(i: Int, s: State): State {
        val insn = insns[i]
        val op = insn.opcode
        val regs = s.regs.copyOf()
        val heap = HashMap(s.heap)
        var result: Abs? = null
        fun set(r: Int, v: Abs, wide: Boolean = false) {
            if (r < regs.size) regs[r] = v
            if (wide && r + 1 < regs.size) regs[r + 1] = TOP
        }
        val a = (insn as? OneRegisterInstruction)?.registerA
        when {
            insn is WideLiteralInstruction && a != null && op.name.startsWith("const") -> set(a, one(KNum(insn.wideLiteral)), op.setsWideRegister())
            (op == Opcode.CONST_STRING || op == Opcode.CONST_STRING_JUMBO) && a != null ->
                set(a, one(KStr(((insn as ReferenceInstruction).reference as StringReference).string)))
            op in MOVES && insn is TwoRegisterInstruction -> set(insn.registerA, s.regs[insn.registerB], op.setsWideRegister())
            op.name.startsWith("move-result") && a != null -> set(a, s.result ?: TOP, op.setsWideRegister())
            // A cast to a key type says which role the key has.
            op == Opcode.CHECK_CAST && a != null -> {
                val role = KEY_ROLES[((insn as ReferenceInstruction).reference as? TypeReference)?.type.orEmpty()]
                (regs[a] as? Top)?.let { if (role != null) set(a, Top(it.dev, role)) }
            }
            op == Opcode.NEW_ARRAY && insn is TwoRegisterInstruction -> {
                val type = ((insn as ReferenceInstruction).reference as TypeReference).type
                val len = single(s.regs[insn.registerB]) as? KNum
                if (len != null && len.v in 0..MAX_ARRAY) {
                    val zero: Any? = if (type.length == 2) 0L else null
                    heap[i] = HArr(type, List(len.v.toInt()) { zero })
                    set(insn.registerA, one(KRef(i)))
                } else {
                    set(insn.registerA, TOP)
                }
            }
            op == Opcode.FILL_ARRAY_DATA && a != null -> {
                val payload = target(i, (insn as OffsetInstruction).codeOffset)?.let { insns[it] } as? ArrayPayload
                val ref = single(s.regs[a]) as? KRef
                val arr = ref?.let { heap[it.id] } as? HArr
                if (payload != null && arr != null) {
                    val values = payload.arrayElements.map { it.toLong() }
                    heap[ref.id] = HArr(arr.type, arr.elems.indices.map { values.getOrNull(it) ?: arr.elems[it] })
                } else {
                    refsOf(s.regs[a]).forEach { heap[it] = HTop(false) }
                }
            }
            op == Opcode.FILLED_NEW_ARRAY || op == Opcode.FILLED_NEW_ARRAY_RANGE -> {
                val type = ((insn as ReferenceInstruction).reference as TypeReference).type
                val elems = registers(insn).map { r -> elementOf(s.regs[r]) }
                heap[i] = HArr(type, elems)
                result = one(KRef(i))
            }
            op.name.startsWith("aput") && insn is ThreeRegisterInstruction -> {
                val ref = single(s.regs[insn.registerB]) as? KRef
                val arr = ref?.let { heap[it.id] } as? HArr
                val idx = (single(s.regs[insn.registerC]) as? KNum)?.v
                if (arr != null && idx != null && idx in arr.elems.indices) {
                    heap[ref.id] = HArr(arr.type, arr.elems.toMutableList().also { it[idx.toInt()] = elementOf(s.regs[insn.registerA]) })
                } else {
                    refsOf(s.regs[insn.registerB]).forEach { heap[it] = HTop(false) }
                }
            }
            op in OR_INT -> orInt(insn, s, ::set)
            op == Opcode.NEW_INSTANCE && a != null -> {
                val type = ((insn as ReferenceInstruction).reference as TypeReference).type
                if (type == STRING_BUILDER || type == STRING) {
                    heap[i] = HNew(type)
                    set(a, one(KRef(i)))
                } else {
                    set(a, TOP)
                }
            }
            op.name.startsWith("sget") && a != null -> {
                val f = (insn as ReferenceInstruction).reference as FieldReference
                val v = staticValue(f, i, heap)
                set(a, KEY_ROLES[f.type]?.let { if (v is Top) Top(v.dev, it) else v } ?: v, op.setsWideRegister())
            }
            op == Opcode.IGET_OBJECT && insn is TwoRegisterInstruction -> {
                val f = (insn as ReferenceInstruction).reference as FieldReference
                set(insn.registerA, KEY_ROLES[f.type]?.let { Top(false, it) } ?: TOP)
            }
            op.name.startsWith("invoke") -> result = declared(reference(insn) as? MethodReference, invoke(i, insn, s, regs, heap))
            a != null && op.setsRegister() -> set(a, TOP, op.setsWideRegister())
        }
        return State(regs, heap, result)
    }

    /** What the return type of [m] says about its result [v]. */
    private fun declared(m: MethodReference?, v: Abs): Abs {
        if (m == null || v !is Top) return v
        val tag = KEY_ROLES[m.returnType] ?: TEXT_BYTES.takeIf { m.definingClass == STRING && m.name == "getBytes" && m.returnType == "[B" }
        return if (tag != null) Top(v.dev, tag) else v
    }

    private fun orInt(insn: Instruction, s: State, set: (Int, Abs, Boolean) -> Unit) {
        val (dst, x, y) = when (insn) {
            is ThreeRegisterInstruction -> Triple(insn.registerA, s.regs[insn.registerB], s.regs[insn.registerC])
            is TwoRegisterInstruction -> if (insn is WideLiteralInstruction) {
                Triple(insn.registerA, s.regs[insn.registerB], one(KNum(insn.wideLiteral)))
            } else {
                Triple(insn.registerA, s.regs[insn.registerA], s.regs[insn.registerB])
            }
            else -> return
        }
        val xs = (x as? Vals)?.set?.map { (it as? KNum)?.v }
        val ys = (y as? Vals)?.set?.map { (it as? KNum)?.v }
        if (xs == null || ys == null || null in xs || null in ys) return set(dst, TOP, false)
        set(dst, vals(xs.flatMap { p -> ys.map { q -> KNum((p!! or q!!).toInt().toLong()) } }.toSet()), false)
    }

    private fun staticValue(f: FieldReference, i: Int, heap: MutableMap<Int, H>): Abs {
        if (f.definingClass == BUILD || f.definingClass.startsWith(BUILD_INNER)) return DEV
        if ((f.definingClass == CHARSETS || f.definingClass == KOTLIN_CHARSETS) && f.name in ASCII_CHARSETS) return one(KStr(f.name.replace('_', '-')))
        val v = statics[fieldKey(f)] ?: return TOP
        v.array?.let {
            heap[i] = it
            return one(KRef(i))
        }
        return v.abs
    }

    /** Models the calls of steps 2–3 and 5; any other call returns TOP and makes the arrays and builders it receives TOP. */
    private fun invoke(i: Int, insn: Instruction, s: State, regs: Array<Abs>, heap: MutableMap<Int, H>): Abs {
        val ref = reference(insn)
        if (ref is CallSiteReference) return concat(ref, registers(insn), s, heap)
        val m = ref as? MethodReference ?: return TOP
        val rs = registers(insn)
        val static = insn.opcode.name.startsWith("invoke-static")
        val args = firsts(rs, m, static).map { r -> r?.let { s.regs[it] } ?: TOP }
        val dev = fromDevice(args, heap)
        val recv = if (static) null else args.firstOrNull()
        val p = m.parameterTypes.map { it.toString() }
        val params = if (static) args else args.drop(1)
        fun str(v: Abs?): String? = (single(v) as? KStr)?.s
        val owner = m.definingClass
        val name = m.name
        return when {
            owner == STRING_BUILDER && name == "<init>" -> {
                val id = (single(recv) as? KRef)?.id ?: return TOP
                heap[id] = when {
                    p.isEmpty() || p == listOf("I") -> HSb("")
                    p.size == 1 && (p[0] == STRING || p[0] == CHAR_SEQUENCE) -> str(params[0])?.let { HSb(it) } ?: HTop(dev)
                    else -> HTop(dev)
                }
                TOP
            }
            owner == STRING_BUILDER && name == "append" && p.size == 1 -> {
                val id = (single(recv) as? KRef)?.id
                val sb = id?.let { heap[it] } as? HSb
                val text = text(params[0], p[0], heap)
                if (id != null) heap[id] = if (sb != null && text != null && sb.text.length + text.length <= MAX_TEXT) HSb(sb.text + text) else HTop(dev)
                recv ?: TOP
            }
            owner == STRING_BUILDER && name == "toString" -> {
                when (val h = (single(recv) as? KRef)?.let { heap[it.id] }) {
                    is HSb -> one(KStr(h.text))
                    is HTop -> Top(h.dev)
                    else -> TOP
                }
            }
            owner == STRING && name == "<init>" -> {
                val id = (single(recv) as? KRef)?.id ?: return TOP
                val made = when {
                    p.isEmpty() -> ""
                    p[0] == STRING -> str(params[0])
                    p[0] == "[B" && (p.size == 1 || charsetOk(params.getOrNull(1))) -> bytesOf(params[0], heap)?.let { String(it, Charsets.UTF_8) }
                    p[0] == "[C" && p.size == 1 -> charsOf(params[0], heap)
                    else -> null
                }
                val v = made?.takeIf { it.length <= MAX_TEXT }?.let { one(KStr(it)) } ?: Top(dev)
                for (r in regs.indices) if (single(regs[r]) == KRef(id)) regs[r] = v
                heap.remove(id)
                TOP
            }
            owner == STRING && name == "concat" -> strings(recv, params[0]) { x, y -> x + y } ?: Top(dev)
            owner == STRING && name == "valueOf" && static && p.size == 1 -> text(params[0], p[0], heap)?.let { one(KStr(it)) } ?: Top(dev)
            owner == STRING && name == "getBytes" && (p.isEmpty() || charsetOk(params[0])) -> {
                val sv = str(recv) ?: return Top(dev)
                heap[i] = HArr("[B", sv.toByteArray(Charsets.UTF_8).map { it.toLong() })
                one(KRef(i))
            }
            owner == STRING && name == "toCharArray" -> {
                val sv = str(recv) ?: return Top(dev)
                heap[i] = HArr("[C", sv.map { it.code.toLong() })
                one(KRef(i))
            }
            owner == CHARSET && name == "forName" -> str(params[0])?.let { one(KStr(it)) } ?: TOP
            owner == ARRAYS && name == "copyOf" && p.size == 2 -> {
                val src = (single(params[0]) as? KRef)?.let { heap[it.id] } as? HArr ?: return TOP
                val n = (single(params[1]) as? KNum)?.v?.takeIf { it in 0..MAX_ARRAY }?.toInt() ?: return TOP
                val zero: Any? = if (src.type.length == 2) 0L else null
                heap[i] = HArr(src.type, List(n) { src.elems.getOrElse(it) { zero } })
                one(KRef(i))
            }
            owner == SYSTEM && name == "arraycopy" -> {
                refsOf(params.getOrNull(2)).forEach { heap[it] = HTop(false) }
                TOP
            }
            owner == ARRAYS && name == "fill" && p.size == 2 -> {
                // Arrays.fill(a, constant) gives a constant array; any other value makes it runtime-determined.
                val value = (single(params[1]) as? KNum)?.v
                val ref = single(params[0]) as? KRef
                val arr = ref?.let { heap[it.id] } as? HArr
                if (value != null && arr != null && arr.type.length == 2) {
                    heap[ref.id] = HArr(arr.type, List(arr.elems.size) { value })
                } else {
                    refsOf(params[0]).forEach { heap[it] = HTop(dev) }
                }
                TOP
            }
            owner == SECURE_SETTINGS && name == "getString" && str(params.getOrNull(1)) == ANDROID_ID -> DEV
            // Null checks only read their argument: R8 writes `Object.getClass()` for Kotlin's checks (demo bank key, FIX04).
            owner == OBJECT && name == "getClass" && p.isEmpty() -> TOP
            owner == OBJECTS && name == "requireNonNull" && p.isNotEmpty() -> params[0]
            owner == INTRINSICS && name.startsWith("check") -> TOP
            else -> {
                writtenArrays(owner, name, p).forEach { k -> refsOf(params.getOrNull(k)).forEach { heap[it] = HTop(false) } }
                // An object passed to any other call may change (Appendix C step 2); sinks only read their arguments.
                if (owner !in sinkOwners) args.forEach { v -> refsOf(v).forEach { heap[it] = HTop(dev) } }
                Top(dev)
            }
        }
    }

    private fun fromDevice(args: List<Abs>, heap: Map<Int, H>): Boolean =
        args.any { it is Top && it.dev } || args.any { v -> refsOf(v).any { (heap[it] as? HTop)?.dev == true } }

    /**
     * A string `+` of Java 9 and newer: `invoke-custom` bootstrapped by `StringConcatFactory`, resolved as
     * `StringBuilder.append` is (A02c). The call site is file content: a damaged one, or one the factory would refuse,
     * gives an unknown value. Another bootstrap method gives TOP.
     */
    private fun concat(site: CallSiteReference, rs: List<Int>, s: State, heap: Map<Int, H>): Abs = try {
        callSiteGuard.check(site)
        val handle = site.methodHandle
        val bootstrap = handle.memberReference as? MethodReference
        if (handle.methodHandleType != MethodHandleType.INVOKE_STATIC || bootstrap?.definingClass != CONCAT_FACTORY || !isConcatBootstrap(bootstrap)) {
            TOP
        } else {
            val proto = site.methodProto
            val types = proto.parameterTypes.takeIf { it.size <= MAX_CONCAT_ARGS }?.map { it.toString() }
            val slots = types?.fold(0) { n, t -> n + if (t == "J" || t == "D") 2 else 1 }
            if (types == null || slots == null || slots > MAX_CONCAT_ARGS || slots != rs.size || proto.returnType != STRING) {
                TOP
            } else {
                var next = 0
                val args = types.map { t ->
                    val v = s.regs.getOrNull(rs[next]) ?: TOP
                    next += if (t == "J" || t == "D") 2 else 1
                    v
                }
                // Strings are decoded only when the recipe asks for them.
                val extra = site.extraArguments.takeIf { it.size <= MAX_CONCAT_ARGS + 1 }
                val text = when {
                    extra == null -> null
                    bootstrap.name == MAKE_CONCAT -> if (extra.isEmpty()) join(ARG_MARK.toString().repeat(types.size), emptyList(), args, types, heap) else null
                    else -> (extra.firstOrNull() as? StringEncodedValue)?.let { join(it.value, extra.drop(1), args, types, heap) }
                }
                text?.let { one(KStr(it)) } ?: Top(fromDevice(args, heap))
            }
        }
    } catch (e: RuntimeException) {
        TOP
    }

    /** `makeConcat` or `makeConcatWithConstants` with the exact parameters of `StringConcatFactory`. */
    private fun isConcatBootstrap(m: MethodReference): Boolean {
        val expected = when (m.name) {
            MAKE_CONCAT -> CONCAT_PARAMS
            MAKE_CONCAT_WITH_CONSTANTS -> CONCAT_WITH_CONSTANTS_PARAMS
            else -> return false
        }
        val params = m.parameterTypes
        return m.returnType == CALL_SITE && params.size == expected.size && params.map { it.toString() } == expected
    }

    /**
     * The joined text: each \u0001 of [recipe] takes the next argument, each \u0002 the next constant. Null when a part is
     * unknown, the marks do not match the arguments and constants, or the recipe or the result is too long.
     */
    private fun join(recipe: String, constants: List<EncodedValue>, args: List<Abs>, types: List<String>, heap: Map<Int, H>): String? {
        if (recipe.length > MAX_TEXT) return null
        val out = StringBuilder()
        var a = 0
        var c = 0
        for (ch in recipe) {
            when (ch) {
                ARG_MARK -> {
                    // An array joins as `[C@..`, not as its content.
                    val t = types.getOrNull(a)?.takeIf { !it.startsWith("[") } ?: return null
                    out.append(text(args[a++], t, heap) ?: return null)
                }
                CONSTANT_MARK -> out.append((constants.getOrNull(c++) as? StringEncodedValue)?.value ?: return null)
                else -> out.append(ch)
            }
            if (out.length > MAX_TEXT) return null
        }
        return out.toString().takeIf { a == args.size && c == constants.size }
    }

    private fun strings(a: Abs?, b: Abs?, f: (String, String) -> String): Abs? {
        val xs = (a as? Vals)?.set?.map { (it as? KStr)?.s ?: return null } ?: return null
        val ys = (b as? Vals)?.set?.map { (it as? KStr)?.s ?: return null } ?: return null
        return vals(xs.flatMap { x -> ys.map { y -> KStr(f(x, y)) } }.toSet())
    }

    private fun charsetOk(v: Abs?): Boolean = (single(v) as? KStr)?.s?.uppercase()?.replace("_", "-") in setOf("UTF-8", "US-ASCII", "ASCII", "UTF8")

    /** Text of an appended or `valueOf` value of parameter type [t]. */
    private fun text(v: Abs?, t: String, heap: Map<Int, H>): String? {
        val k = single(v) ?: return null
        return when (t) {
            "I", "J", "S", "B" -> (k as? KNum)?.v?.toString()
            "C" -> (k as? KNum)?.v?.toInt()?.toChar()?.toString()
            "Z" -> (k as? KNum)?.v?.let { (it != 0L).toString() }
            "[C" -> charsOf(v, heap)
            else -> (k as? KStr)?.s
        }
    }

    private fun bytesOf(v: Abs?, heap: Map<Int, H>): ByteArray? {
        val arr = (single(v) as? KRef)?.let { heap[it.id] } as? HArr ?: return null
        if (arr.elems.any { it !is Long }) return null
        return ByteArray(arr.elems.size) { (arr.elems[it] as Long).toByte() }
    }

    private fun charsOf(v: Abs?, heap: Map<Int, H>): String? {
        val arr = (single(v) as? KRef)?.let { heap[it.id] } as? HArr ?: return null
        if (arr.elems.any { it !is Long }) return null
        return String(CharArray(arr.elems.size) { (arr.elems[it] as Long).toInt().toChar() })
    }

    private fun elementOf(v: Abs): Any? = when (val k = single(v)) {
        is KNum -> k.v
        is KStr -> k.s
        else -> null
    }

    // ---- results ---------------------------------------------------------------------------------------------------

    private fun resolve(insn: Instruction, m: MethodReference, s: State): ResolvedCall {
        val static = insn.opcode.name.startsWith("invoke-static")
        val types = (if (static) emptyList() else listOf(m.definingClass)) + m.parameterTypes.map { it.toString() }
        val regs = firsts(registers(insn), m, static)
        val args = mutableListOf<ArgValue>()
        val sources = mutableListOf<String?>()
        regs.forEachIndexed { k, r ->
            val v = r?.let { s.regs.getOrNull(it) } ?: TOP
            if (k == 0 && !static) {
                args += ArgValue.Runtime
                sources += null
                return@forEachIndexed
            }
            val arg = argValue(v, types[k], s.heap)
            args += arg
            sources += when {
                (v is Top && v.dev) || refsOf(v).any { (s.heap[it] as? HTop)?.dev == true } -> DEVICE_ID
                v is Top && v.tag != null -> v.tag
                // The bytes of a constant text are tracked as an array made by `getBytes`.
                refsOf(v).let { refs -> refs.isNotEmpty() && refs.all(::fromText) } -> TEXT_BYTES
                // An object argument that is `const 0` on every path is `null` (TRI01-6: `KeyStore.load(null, ..)`).
                types[k].length > 1 && (v as? Vals)?.set?.let { set -> set.isNotEmpty() && set.all { it == KNum(0) } } == true -> NULL_REF
                // A constant all the same, only longer than one may be (F02k).
                arg == ArgValue.Runtime && tooLong(v, types[k], s.heap) -> TOO_LONG
                else -> null
            }
        }
        return ResolvedCall(args, sources)
    }

    private fun fromText(index: Int): Boolean {
        val m = insns.getOrNull(index)?.let { reference(it) as? MethodReference } ?: return false
        return m.definingClass == STRING && m.name == "getBytes"
    }

    private fun argValue(v: Abs, type: String, heap: Map<Int, H>): ArgValue {
        val set = (v as? Vals)?.set ?: return ArgValue.Runtime
        val texts = set.map { k -> encode(k, type, heap) ?: return ArgValue.Runtime }.distinct()
        if (texts.any { it.toByteArray(Charsets.UTF_8).size > MAX_CONST_BYTES }) return ArgValue.Runtime
        return when (texts.size) {
            1 -> ArgValue.Const(texts[0])
            in 2..MAX_VALUES -> ArgValue.Possible(texts.map { ArgValue.Const(it) }.sortedWith(ModelOrder.const))
            else -> ArgValue.Runtime
        }
    }

    private fun tooLong(v: Abs, type: String, heap: Map<Int, H>): Boolean =
        (v as? Vals)?.set?.any { k -> (encode(k, type, heap)?.toByteArray(Charsets.UTF_8)?.size ?: 0) > MAX_CONST_BYTES } == true

    /** The P06b value format: numbers as decimal, `byte[]` as hex, `char[]` as text, `String[]` joined with `\n`. */
    private fun encode(k: K, type: String, heap: Map<Int, H>): String? = when (k) {
        is KNum -> if (type.length == 1) k.v.toString() else null // a 0 passed as an object is `null`
        is KStr -> if (type.length == 1 || type.startsWith("[")) null else k.s
        is KRef -> (heap[k.id] as? HArr)?.let(::encodeArray)
    }

    /**
     * An array whose every element has the element type's kind; any other element (a `null` written as `const/4 0`
     * into a `String[]`, a string stored into a `byte[]` by odd code) makes the value runtime-determined (FIX04).
     */
    private fun encodeArray(h: HArr): String? {
        if (h.type == STRING_ARRAY) return h.elems.map { it as? String ?: return null }.joinToString("\n")
        if (h.type.length != 2) return null
        val nums = h.elems.map { it as? Long ?: return null }
        return when (h.type) {
            "[B" -> nums.joinToString("") { "%02x".format(it.toInt() and BYTE_MASK) }
            "[C" -> String(CharArray(nums.size) { nums[it].toInt().toChar() })
            else -> nums.joinToString(",")
        }
    }

    /**
     * Arrays that a call writes into (FIX04): `nextBytes(byte[])` of any random source, the output-array forms of
     * `Cipher.doFinal/update`, `Mac.doFinal(byte[], int)` and `MessageDigest.digest(byte[], int, int)`. Positions are
     * parameter indexes (receiver not counted). The tracker forgets their content, even when the owner is a sink.
     */
    private fun writtenArrays(owner: String, name: String, p: List<String>): List<Int> = when {
        name == "nextBytes" && p == listOf("[B") -> listOf(0)
        owner == CIPHER && name == "doFinal" && p == listOf("[B", "I") -> listOf(0)
        owner == CIPHER && (name == "doFinal" || name == "update") -> p.indices.filter { it > 0 && p[it] == "[B" }
        owner == MAC && name == "doFinal" && p == listOf("[B", "I") -> listOf(0)
        owner == MESSAGE_DIGEST && name == "digest" && p == listOf("[B", "I", "I") -> listOf(0)
        else -> emptyList()
    }

    // ---- helpers ---------------------------------------------------------------------------------------------------

    internal fun registers(insn: Instruction): List<Int> = when (insn) {
        is FiveRegisterInstruction -> listOf(insn.registerC, insn.registerD, insn.registerE, insn.registerF, insn.registerG).take(insn.registerCount)
        is RegisterRangeInstruction -> (insn.startRegister until insn.startRegister + insn.registerCount).toList()
        else -> emptyList()
    }

    internal fun firsts(rs: List<Int>, m: MethodReference, static: Boolean): List<Int?> {
        val out = mutableListOf<Int?>()
        var r = 0
        if (!static) out += rs.getOrNull(r++)
        for (p in m.parameterTypes) {
            out += rs.getOrNull(r)
            r += if (p.toString() == "J" || p.toString() == "D") 2 else 1
        }
        return out
    }

    private fun refsOf(v: Abs?): List<Int> = (v as? Vals)?.set?.mapNotNull { (it as? KRef)?.id }.orEmpty()

    public companion object {
        public const val DEVICE_ID: String = "device-id"

        /** [CallSite.argSources] marker: the object argument is `null` on every path (TRI01-6). */
        public const val NULL_REF: String = "null"

        /** [CallSite.argSources] marker: a constant longer than the tracker hands on (F02k). */
        public const val TOO_LONG: String = "constant-too-long"

        /** [CallSite.argSources] markers (F02a): the declared type of a key, and the bytes of a text. */
        public const val PRIVATE_KEY: String = "private-key"
        public const val PUBLIC_KEY: String = "public-key"
        public const val TEXT_BYTES: String = "text-bytes"
        private val KEY_ROLES: Map<String, String> = listOf("PrivateKey", "interfaces/RSAPrivateKey", "interfaces/RSAPrivateCrtKey", "interfaces/RSAMultiPrimePrivateCrtKey")
            .associate { "Ljava/security/$it;" to PRIVATE_KEY } +
            listOf("PublicKey", "interfaces/RSAPublicKey").associate { "Ljava/security/$it;" to PUBLIC_KEY }
        private const val MAX_VALUES = 16
        private const val MAX_ARRAY = 4096L
        private const val MAX_TEXT = 4096
        private const val MAX_CONST_BYTES = 4096
        private const val BYTE_MASK = 0xff
        private const val STRING = "Ljava/lang/String;"
        private const val CHAR_SEQUENCE = "Ljava/lang/CharSequence;"
        private const val STRING_BUILDER = "Ljava/lang/StringBuilder;"
        private const val CONCAT_FACTORY = "Ljava/lang/invoke/StringConcatFactory;"
        private const val MAKE_CONCAT = "makeConcat"
        private const val MAKE_CONCAT_WITH_CONSTANTS = "makeConcatWithConstants"
        private const val ARG_MARK = '\u0001'
        private const val CONSTANT_MARK = '\u0002'
        private const val CALL_SITE = "Ljava/lang/invoke/CallSite;"
        private val CONCAT_PARAMS = listOf("Ljava/lang/invoke/MethodHandles\$Lookup;", STRING, "Ljava/lang/invoke/MethodType;")
        private val CONCAT_WITH_CONSTANTS_PARAMS = CONCAT_PARAMS + listOf(STRING, "[Ljava/lang/Object;")

        /** `StringConcatFactory`'s own limit of argument slots. */
        private const val MAX_CONCAT_ARGS = 200
        private const val CHARSET = "Ljava/nio/charset/Charset;"
        private const val CHARSETS = "Ljava/nio/charset/StandardCharsets;"
        private const val KOTLIN_CHARSETS = "Lkotlin/text/Charsets;"
        private const val ARRAYS = "Ljava/util/Arrays;"
        private const val STRING_ARRAY = "[Ljava/lang/String;"
        private const val OBJECT = "Ljava/lang/Object;"
        private const val OBJECTS = "Ljava/util/Objects;"
        private const val INTRINSICS = "Lkotlin/jvm/internal/Intrinsics;"
        private const val CIPHER = "Ljavax/crypto/Cipher;"
        private const val MAC = "Ljavax/crypto/Mac;"
        private const val MESSAGE_DIGEST = "Ljava/security/MessageDigest;"
        private const val SYSTEM = "Ljava/lang/System;"
        private const val SECURE_SETTINGS = "Landroid/provider/Settings\$Secure;"
        private const val ANDROID_ID = "android_id"
        private const val BUILD = "Landroid/os/Build;"
        private const val BUILD_INNER = "Landroid/os/Build$"
        private val ASCII_CHARSETS = setOf("UTF_8", "US_ASCII")
        internal val TOP: Abs = Top(false)
        internal val DEV: Abs = Top(true)
        internal val MOVES = setOf(
            Opcode.MOVE, Opcode.MOVE_FROM16, Opcode.MOVE_16, Opcode.MOVE_WIDE, Opcode.MOVE_WIDE_FROM16, Opcode.MOVE_WIDE_16,
            Opcode.MOVE_OBJECT, Opcode.MOVE_OBJECT_FROM16, Opcode.MOVE_OBJECT_16,
        )
        private val OR_INT = setOf(Opcode.OR_INT, Opcode.OR_INT_2ADDR, Opcode.OR_INT_LIT16, Opcode.OR_INT_LIT8)

        internal fun one(k: K): Abs = Vals(setOf(k))

        internal fun vals(set: Set<K>): Abs = if (set.size > MAX_VALUES) TOP else Vals(set)

        internal fun single(v: Abs?): K? = (v as? Vals)?.set?.singleOrNull()

        public fun fieldKey(f: FieldReference): String = "${f.definingClass}->${f.name}:${f.type}"

        /** A `static_values` entry: number or string. */
        internal fun fromStaticValue(v: String, isString: Boolean): StaticValue = StaticValue(one(if (isString) KStr(v) else KNum(v.toLong())), null)
    }
}
