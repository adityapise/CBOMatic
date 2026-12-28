package dev.cbomatic.analyzers.dex

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
import dev.cbomatic.analyzers.dex.sinks.SinkTable
import dev.cbomatic.api.ArgValue
import java.util.TreeSet

/**
 * Proves the AES key size of `Cipher.init` calls (C02) and `SecretKeySpec` constructors (C02b) inside one method. [CallSite.argOrigins] ignores branches, so it
 * cannot prove a size; this is a second fixpoint over the control-flow graph of [tracker], after its constants in [calls]
 * are known. It follows only lengths and object identities, never key bytes (§5.5).
 *
 * A size is known from: a `byte[]` made in this method with a constant length (`new-array`, `Arrays.copyOf` /
 * `copyOfRange`, `getBytes` of an ASCII literal, `digest()` of a fixed-length hash, `getEncoded` of a key of known size)
 * given to `SecretKeySpec`; the constant length argument of `SecretKeySpec(key, off, len, alg)`; `KeyGenerator` AES with
 * `init(size)`; and PBKDF2 with a constant key length. Everything else (parameters, fields, other methods) is unknown, and
 * so is a join of two different sizes. A cipher that other code of the app can reach (field, array, call) gets no size.
 */
internal class KeySizePass(private val tracker: ConstantTracker, private val calls: Map<Int, ResolvedCall>) {
    private sealed interface Obj

    /** A `byte[]` of [length] bytes; Java array lengths never change, whatever is written into it. */
    private data class Bytes(val length: Int) : Obj

    /** An ASCII string literal: one byte per character in every charset the tracker names. */
    private data class Text(val length: Int) : Obj

    /** A key of [bits] bits: 128, 192 or 256. */
    private data class Key(val bits: Int) : Obj

    /** A `MessageDigest` with [length] output bytes. */
    private data class Digest(val length: Int) : Obj

    /** A PBKDF2 `SecretKeyFactory`. */
    private data object Pbkdf2 : Obj

    /** A `PBEKeySpec` with a constant key length. */
    private data class PbeSpec(val bits: Int) : Obj

    /** A `Cipher` or `KeyGenerator` made by `getInstance`, or an uninitialised new object, named by its instruction. */
    private data class Ref(val id: Int) : Obj

    /** What a register may hold; [open] = also something not known here. */
    private data class V(val objs: Set<Obj>, val open: Boolean) {
        val only: Obj? get() = if (open) null else objs.singleOrNull()
        val refs: List<Int> get() = objs.mapNotNull { (it as? Ref)?.id }
    }

    /** [gens]: the size of each `KeyGenerator`, or [UNSET] / [ESCAPED]. */
    private class State(val regs: List<V>, val gens: Map<Int, Int>, val result: V)

    private class TooManyObjects : Exception(null, null, false, false)

    private val insns = tracker.insns

    /** Ciphers in a field or an array, or given to a method outside the platform: other code may `init` them with another key. */
    private val sharedCiphers = HashSet<Int>()

    /** Ciphers given to a platform method, which may hand them back to this method (`List.get`). */
    private val lentCiphers = HashSet<Int>()

    /** `Cipher.getInstance` or `SecretKeySpec.<init>` instruction index → proven key bits; null when the step budget ran out. */
    fun run(): Map<Int, Int>? {
        val inits = insns.indices.filter { isCipherInit(method(insns[it])) }
        val specs = insns.indices.filter { isSpecInit(method(insns[it])) }
        if (inits.isEmpty() && specs.isEmpty()) return emptyMap()
        val pre = try {
            fixpoint() ?: return null
        } catch (_: TooManyObjects) {
            return emptyMap()
        }
        // null in a list = an `init` whose key size is not known.
        val sizes = HashMap<Int, MutableList<Int?>>()
        val elsewhere = mutableListOf<Int?>()
        for (i in inits) {
            val s = pre[i] ?: continue
            val m = method(insns[i])!!
            val args = arguments(insns[i], m, s)
            val bits = if (m.parameterTypes[1].toString() == KEY) (args[2].only as? Key)?.bits else null
            args[0].refs.forEach { sizes.getOrPut(it) { mutableListOf() } += bits }
            if (args[0].open) elsewhere += bits
        }
        val out = HashMap<Int, Int>()
        for (i in specs) {
            val s = pre[i] ?: continue
            val m = method(insns[i])!!
            specKey(i, m, arguments(insns[i], m, s))?.let { out[i] = it.bits }
        }
        for ((cipher, own) in sizes) {
            if (cipher in sharedCiphers) continue
            val all = if (cipher in lentCiphers) own + elsewhere else own
            all.distinct().singleOrNull()?.let { out[cipher] = it }
        }
        return out
    }

    private fun fixpoint(): Array<State?>? {
        val pre = arrayOfNulls<State>(insns.size)
        pre[0] = State(List(tracker.registerCount) { UNKNOWN }, emptyMap(), UNKNOWN)
        val work = TreeSet<Int>().apply { add(0) }
        val handlers = tracker.handlerEdges()
        fun flow(to: Int, s: State) {
            val old = pre[to]
            val joined = if (old == null) s else join(old, s)
            if (old == null || old.regs != joined.regs || old.gens != joined.gens || old.result != joined.result) {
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
            for (h in handlers[i].orEmpty()) {
                flow(h, State(s.regs, s.gens, UNKNOWN))
                // The call may have changed a generator before it threw.
                if (out.gens != s.gens) flow(h, State(s.regs, out.gens, UNKNOWN))
            }
        }
        return pre
    }

    // ---- lattice ---------------------------------------------------------------------------------------------------

    private fun join(a: V, b: V): V {
        if (a == b) return a
        val all = a.objs + b.objs
        val refs = all.filterIsInstance<Ref>().toSet()
        if (refs.size > MAX_REFS) throw TooManyObjects()
        // Two different facts, or a fact and something unknown, prove nothing. Object names stay: they are "may be".
        val open = a.open || b.open || all.size - refs.size > 1
        return V(if (open) refs else all, open)
    }

    private fun join(a: State, b: State): State {
        val gens = HashMap(a.gens)
        for ((k, v) in b.gens) gens[k] = a.gens[k]?.let { mix(it, v) } ?: v
        return State(a.regs.indices.map { join(a.regs[it], b.regs[it]) }, gens, join(a.result, b.result))
    }

    private fun mix(a: Int, b: Int): Int = if (a == b) a else if (a == ESCAPED || b == ESCAPED) ESCAPED else UNSET

    // ---- transfer --------------------------------------------------------------------------------------------------

    private fun transfer(i: Int, s: State): State {
        val insn = insns[i]
        val op = insn.opcode
        val regs = s.regs.toMutableList()
        val gens = HashMap(s.gens)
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
            (op == Opcode.CONST_STRING || op == Opcode.CONST_STRING_JUMBO) && a != null -> {
                val text = ((insn as ReferenceInstruction).reference as StringReference).string
                set(a, if (text.all { it.code in 0..MAX_ASCII }) known(Text(text.length)) else UNKNOWN)
            }
            op == Opcode.NEW_INSTANCE && a != null -> {
                val type = ((insn as ReferenceInstruction).reference as TypeReference).type
                forget(regs, i)
                set(a, if (type == SinkTable.SECRET_KEY_SPEC || type == SinkTable.PBE_SPEC) known(Ref(i)) else UNKNOWN)
            }
            op == Opcode.NEW_ARRAY && a != null -> set(a, tracker.byteArrayLengths[i]?.let { known(Bytes(it)) } ?: UNKNOWN)
            op.name.startsWith("invoke") -> result = invoke(i, insn, s, regs, gens)
            op == Opcode.FILLED_NEW_ARRAY || op == Opcode.FILLED_NEW_ARRAY_RANGE -> tracker.registers(insn).forEach { escape(s.regs[it], gens) }
            (op.name.startsWith("iput") || op.name.startsWith("sput") || op.name.startsWith("aput")) && a != null -> escape(s.regs[a], gens)
            a != null && op.setsRegister() -> set(a, UNKNOWN)
        }
        return State(regs, gens, result)
    }

    /** The result of one call; updates generator sizes and turns a new object into its key at `<init>`. */
    private fun invoke(i: Int, insn: Instruction, s: State, regs: MutableList<V>, gens: MutableMap<Int, Int>): V {
        val m = method(insn)
        if (m == null) {
            tracker.registers(insn).forEach { escape(s.regs[it], gens) }
            return UNKNOWN
        }
        val args = arguments(insn, m, s)
        val owner = m.definingClass
        val name = m.name
        val p = m.parameterTypes.joinToString("")
        val static = insn.opcode.name.startsWith("invoke-static")
        fun text(k: Int): String? = (calls[i]?.args?.getOrNull(k) as? ArgValue.Const)?.v
        fun int(k: Int): Int? = text(k)?.toIntOrNull()
        fun made(o: Obj?): V = if (o == null) UNKNOWN else known(o)
        return when {
            owner == SinkTable.CIPHER -> if (static && name == "getInstance") known(Ref(i)) else UNKNOWN
            owner == SinkTable.KEYGEN && static && name == "getInstance" -> {
                // The generator this instruction made in an earlier round of a loop is another object.
                forget(regs, i)
                gens[i] = if (text(0)?.trim().equals("AES", ignoreCase = true)) UNSET else ESCAPED
                known(Ref(i))
            }
            owner == SinkTable.KEYGEN && name == "init" -> {
                val size = if (p == "I" || p == "ILjava/security/SecureRandom;") int(1)?.takeIf { it in AES_BITS } ?: UNSET else UNSET
                val sure = args[0].only is Ref
                for (g in args[0].refs) gens[g]?.let { old -> gens[g] = if (sure && old != ESCAPED) size else mix(old, size) }
                UNKNOWN
            }
            owner == SinkTable.KEYGEN && name == "generateKey" -> {
                val sizes = args[0].refs.map { gens[it] ?: UNSET }.distinct()
                made(sizes.singleOrNull()?.takeIf { !args[0].open && it in AES_BITS }?.let(::Key))
            }
            owner == SinkTable.KEYGEN -> UNKNOWN
            owner == SinkTable.DIGEST && static && name == "getInstance" -> made(text(0)?.uppercase()?.let { DIGESTS[it] }?.let(::Digest))
            owner == SinkTable.DIGEST && name == "digest" && (p == "" || p == "[B") -> made((args[0].only as? Digest)?.let { Bytes(it.length) })
            owner == STRING && name == "getBytes" && (p == "" || (p == STRING || p == CHARSET) && text(1)?.uppercase()?.replace('_', '-') in ASCII_BASED) ->
                made((args[0].only as? Text)?.let { Bytes(it.length) })
            owner == ARRAYS && name == "copyOf" && p == "[BI" -> made(int(1)?.takeIf { it >= 0 }?.let(::Bytes))
            owner == ARRAYS && name == "copyOfRange" && p == "[BII" -> {
                val from = int(1)
                val to = int(2)
                made(if (from != null && to != null && from in 0..to) Bytes(to - from) else null)
            }
            owner == "[B" && name == "clone" -> made(args[0].only as? Bytes)
            owner in KEY_TYPES && name == "getEncoded" -> made((args[0].only as? Key)?.let { Bytes(it.bits / BYTE_BITS) })
            owner == SinkTable.SECRET_KEY_SPEC && name == "<init>" -> initialised(args[0], made(specKey(i, m, args)), regs)
            owner == SinkTable.PBE_SPEC && name == "<init>" -> initialised(args[0], made(if (p == "[C[BII") int(4)?.let(::PbeSpec) else null), regs)
            owner == SinkTable.SKF && static && name == "getInstance" -> made(if (text(0)?.uppercase()?.startsWith("PBKDF2WITH") == true) Pbkdf2 else null)
            owner == SinkTable.SKF && name == "generateSecret" ->
                made(if (args[0].only == Pbkdf2) (args[1].only as? PbeSpec)?.let { key(it.bits.toLong()) } else null)
            // Null checks only read their argument (as in the tracker).
            owner == OBJECTS && name == "requireNonNull" -> args[0]
            owner == INTRINSICS && name.startsWith("check") || owner == OBJECT && name == "getClass" -> UNKNOWN
            else -> {
                val platform = PLATFORM.any { owner.startsWith(it) }
                args.forEach { escape(it, gens, platform) }
                UNKNOWN
            }
        }
    }

    /** The key a `SecretKeySpec` constructor at [i] makes: of the array, or of the constant `len` argument. */
    private fun specKey(i: Int, m: MethodReference, args: List<V>): Key? {
        val length = if (m.parameterTypes.joinToString("") == "[BII$STRING") {
            (calls[i]?.args?.getOrNull(3) as? ArgValue.Const)?.v?.toIntOrNull()
        } else {
            (args[1].only as? Bytes)?.length
        }
        return length?.let { key(it.toLong() * BYTE_BITS) }
    }

    /** `<init>` on the new object in [receiver]: every register that holds it now holds [value]. */
    private fun initialised(receiver: V, value: V, regs: MutableList<V>): V {
        val made = receiver.only as? Ref
        for (r in regs.indices) if (made != null && regs[r].only == made) regs[r] = value
        return UNKNOWN
    }

    /** Registers that may still hold the object an earlier run of instruction [i] made. */
    private fun forget(regs: MutableList<V>, i: Int) {
        for (r in regs.indices) if (Ref(i) in regs[r].objs) regs[r] = V(regs[r].objs - Ref(i), true)
    }

    /** Other code may now use the object: a generator's size is no longer known, nor a cipher's unless only the [platform] got it. */
    private fun escape(v: V, gens: MutableMap<Int, Int>, platform: Boolean = false) {
        for (id in v.refs) if (id in gens) gens[id] = ESCAPED else if (platform) lentCiphers += id else sharedCiphers += id
    }

    private fun key(bits: Long): Key? = AES_BITS.firstOrNull { it.toLong() == bits }?.let(::Key)

    private fun known(o: Obj) = V(setOf(o), false)

    private fun method(insn: Instruction): MethodReference? =
        if (insn.opcode.name.startsWith("invoke")) (insn as? ReferenceInstruction)?.reference as? MethodReference else null

    private fun isCipherInit(m: MethodReference?) = m != null && m.definingClass == SinkTable.CIPHER && m.name == "init" && m.parameterTypes.size >= 2

    private fun isSpecInit(m: MethodReference?) = m != null && m.definingClass == SinkTable.SECRET_KEY_SPEC && m.name == "<init>"

    /** The receiver (non-static calls) and one value per parameter. */
    private fun arguments(insn: Instruction, m: MethodReference, s: State): List<V> =
        tracker.firsts(tracker.registers(insn), m, insn.opcode.name.startsWith("invoke-static")).map { r -> r?.let { s.regs.getOrNull(it) } ?: UNKNOWN }

    private companion object {
        /** Generator states: no single known size, and used by code this pass does not see. */
        const val UNSET = 0
        const val ESCAPED = -1
        const val MAX_REFS = 16
        const val MAX_ASCII = 0x7f
        const val BYTE_BITS = 8
        const val STRING = "Ljava/lang/String;"
        const val CHARSET = "Ljava/nio/charset/Charset;"
        const val ARRAYS = "Ljava/util/Arrays;"
        const val OBJECT = "Ljava/lang/Object;"
        const val OBJECTS = "Ljava/util/Objects;"
        const val INTRINSICS = "Lkotlin/jvm/internal/Intrinsics;"
        const val KEY = "Ljava/security/Key;"
        val PLATFORM = listOf("Ljava/", "Ljavax/", "Landroid/")
        val AES_BITS = setOf(128, 192, 256)
        val KEY_TYPES = setOf(KEY, "Ljavax/crypto/SecretKey;", SinkTable.SECRET_KEY_SPEC)
        val ASCII_BASED = setOf("UTF-8", "UTF8", "US-ASCII", "ASCII", "ISO-8859-1")

        /** Hashes whose whole output can be an AES key. */
        val DIGESTS = mapOf("MD5" to 16, "SHA-256" to 32, "SHA256" to 32, "SHA3-256" to 32)
        val UNKNOWN = V(emptySet(), true)
    }
}
