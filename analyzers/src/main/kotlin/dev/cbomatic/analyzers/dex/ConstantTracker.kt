package dev.cbomatic.analyzers.dex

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
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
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

/** TOP; [dev] = the value comes from a device identifier (step 5). */
internal data class Top(val dev: Boolean) : Abs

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
        pre[0] = State(Array(impl.registerCount) { TOP }, emptyMap(), null)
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
            val ref = (insn as? ReferenceInstruction)?.reference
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
        a is Top || b is Top -> Top((a as? Top)?.dev == true || (b as? Top)?.dev == true)
        else -> vals((a as Vals).set + (b as Vals).set)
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
            op == Opcode.CHECK_CAST -> Unit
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
                set(a, staticValue(f, i, heap), op.setsWideRegister())
            }
            op.name.startsWith("invoke") -> result = invoke(i, insn, s, regs, heap)
            a != null && op.setsRegister() -> set(a, TOP, op.setsWideRegister())
        }
        return State(regs, heap, result)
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
        val m = (insn as ReferenceInstruction).reference as? MethodReference ?: return TOP
        val rs = registers(insn)
        val static = insn.opcode.name.startsWith("invoke-static")
        val args = firsts(rs, m, static).map { r -> r?.let { s.regs[it] } ?: TOP }
        val dev = args.any { it is Top && it.dev } || args.any { v -> refsOf(v).any { (heap[it] as? HTop)?.dev == true } }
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
            args += argValue(v, types[k], s.heap)
            sources += when {
                (v is Top && v.dev) || refsOf(v).any { (s.heap[it] as? HTop)?.dev == true } -> DEVICE_ID
                // An object argument that is `const 0` on every path is `null` (TRI01-6: `KeyStore.load(null, ..)`).
                types[k].length > 1 && (v as? Vals)?.set?.let { set -> set.isNotEmpty() && set.all { it == KNum(0) } } == true -> NULL_REF
                else -> null
            }
        }
        return ResolvedCall(args, sources)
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
        private const val MAX_VALUES = 16
        private const val MAX_ARRAY = 4096L
        private const val MAX_TEXT = 4096
        private const val MAX_CONST_BYTES = 4096
        private const val BYTE_MASK = 0xff
        private const val STRING = "Ljava/lang/String;"
        private const val CHAR_SEQUENCE = "Ljava/lang/CharSequence;"
        private const val STRING_BUILDER = "Ljava/lang/StringBuilder;"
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
