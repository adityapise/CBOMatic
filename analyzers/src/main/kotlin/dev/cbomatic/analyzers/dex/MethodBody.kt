package dev.cbomatic.analyzers.dex

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.SwitchPayload
import com.android.tools.smali.dexlib2.iface.instruction.WideLiteralInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference

/** What a [BodyOp] does, as far as the risky-TLS-code tests (§5.3, A.16) need to know. */
public enum class OpKind { RETURN_VOID, RETURN, THROW, INVOKE, CONST, MOVE_RESULT, GOTO, IF, SWITCH, PAYLOAD, OTHER }

/**
 * One instruction of a [MethodBody]. [target] is the invoked method (`Lx;->m(..)R`); [register] is the register a
 * CONST, MOVE_RESULT or OTHER writes, or the one a RETURN returns; [branches] are op indices (GOTO, IF, SWITCH).
 */
public data class BodyOp(
    val kind: OpKind,
    val target: String? = null,
    val register: Int? = null,
    val literal: Long? = null,
    val branches: List<Int> = emptyList(),
)

/** A try range in op indices ([end] exclusive); a handler [type] of null is a catch-all. */
public data class TryRange(val start: Int, val end: Int, val handlers: List<Handler>) {
    public data class Handler(val type: String?, val target: Int)
}

/**
 * A compact copy of one method body, kept only for `checkServerTrusted`- and `verify`-shaped methods (P12): ops in
 * instruction order with branch targets as op indices, and try ranges.
 */
public data class MethodBody(val ops: List<BodyOp>, val tries: List<TryRange>) {
    public companion object {
        private const val CERTS = "[Ljava/security/cert/X509Certificate;"
        private const val STRING = "Ljava/lang/String;"
        private const val SESSION = "Ljavax/net/ssl/SSLSession;"

        /** `checkServerTrusted(chain, authType, …)V` shape, also a lambda or forwarding body with extra parameters. */
        public fun isTrustShape(params: List<String>, ret: String): Boolean = ret == "V" && pair(params, CERTS, STRING)

        /** `verify(hostname, session)Z` shape, also a lambda body with captured parameters first. */
        public fun isVerifyShape(params: List<String>, ret: String): Boolean = ret == "Z" && pair(params, STRING, SESSION)

        private fun pair(params: List<String>, a: String, b: String) = (0 until params.size - 1).any { params[it] == a && params[it + 1] == b }

        /** Builds the body; addresses that point at no instruction are dropped (a malformed branch ends the path). */
        public fun of(impl: MethodImplementation): MethodBody {
            val insns = impl.instructions.toList()
            val address = IntArray(insns.size)
            var at = 0
            insns.forEachIndexed { i, insn ->
                address[i] = at
                at += insn.codeUnits
            }
            val indexOf = HashMap<Int, Int>(insns.size * 2)
            address.forEachIndexed { i, a -> indexOf[a] = i }
            val ops = insns.mapIndexed { i, insn ->
                val op = insn.opcode
                val reg = (insn as? OneRegisterInstruction)?.registerA
                when {
                    op == Opcode.RETURN_VOID || op == Opcode.RETURN_VOID_BARRIER || op == Opcode.RETURN_VOID_NO_BARRIER -> BodyOp(OpKind.RETURN_VOID)
                    op == Opcode.RETURN || op == Opcode.RETURN_OBJECT || op == Opcode.RETURN_WIDE -> BodyOp(OpKind.RETURN, register = reg)
                    op == Opcode.THROW -> BodyOp(OpKind.THROW)
                    op.name.startsWith("invoke") -> BodyOp(OpKind.INVOKE, target = ((insn as? ReferenceInstruction)?.reference as? MethodReference)?.let(::symbol))
                    op.name.startsWith("move-result") -> BodyOp(OpKind.MOVE_RESULT, register = reg)
                    insn is SwitchPayload || op == Opcode.ARRAY_PAYLOAD -> BodyOp(OpKind.PAYLOAD)
                    op == Opcode.PACKED_SWITCH || op == Opcode.SPARSE_SWITCH -> {
                        val payload = (insn as OffsetInstruction).codeOffset + address[i]
                        val elements = (indexOf[payload]?.let { insns[it] } as? SwitchPayload)?.switchElements.orEmpty()
                        BodyOp(OpKind.SWITCH, register = reg, branches = elements.mapNotNull { indexOf[address[i] + it.offset] }.distinct().sorted())
                    }
                    op.name.startsWith("goto") -> BodyOp(OpKind.GOTO, branches = listOfNotNull(indexOf[address[i] + (insn as OffsetInstruction).codeOffset]))
                    op.name.startsWith("if-") -> BodyOp(OpKind.IF, branches = listOfNotNull(indexOf[address[i] + (insn as OffsetInstruction).codeOffset]))
                    op.name.startsWith("const") && insn is WideLiteralInstruction -> BodyOp(OpKind.CONST, register = reg, literal = insn.wideLiteral)
                    else -> BodyOp(OpKind.OTHER, register = reg?.takeIf { op.setsRegister() })
                }
            }
            val tries = impl.tryBlocks.mapNotNull { t ->
                val start = indexOf[t.startCodeAddress] ?: return@mapNotNull null
                val end = indexOf[t.startCodeAddress + t.codeUnitCount] ?: insns.size
                TryRange(start, end, t.exceptionHandlers.mapNotNull { h -> indexOf[h.handlerCodeAddress]?.let { TryRange.Handler(h.exceptionType, it) } })
            }
            return MethodBody(ops, tries)
        }

        private fun symbol(m: MethodReference) = "${m.definingClass}->${m.name}(${m.parameterTypes.joinToString("")})${m.returnType}"
    }
}
