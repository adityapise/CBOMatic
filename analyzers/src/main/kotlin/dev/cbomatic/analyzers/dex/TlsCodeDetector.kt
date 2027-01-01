package dev.cbomatic.analyzers.dex

import com.android.tools.smali.dexlib2.AccessFlags
import dev.cbomatic.analyzers.dex.sinks.Attribution
import dev.cbomatic.analyzers.dex.sinks.SinkRules
import dev.cbomatic.api.CodeFinding
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.Location
import dev.cbomatic.api.Usage

/**
 * A risky-TLS-code finding that holds only if [type] is, or extends / implements, one of [anyOf] (dotted names); an
 * empty [anyOf] always holds. The DEX unit judges the code; the TLS analyzer checks the type against the class
 * hierarchy of every DEX file, so a trust manager whose parent class sits in another DEX file is found (P12 owner
 * decision 19 Dec 2026).
 */
public data class TlsCodeCandidate(val finding: CodeFinding, val type: String, val anyOf: List<String>)

/** Direct supertypes per class (dotted), merged over every DEX file of the input. */
public class TlsHierarchy(private val supers: Map<String, List<String>>) {
    /** True if [type] is one of [targets] or reaches one through superclasses and interfaces. */
    public fun isOrExtends(type: String, targets: Collection<String>): Boolean {
        if (targets.isEmpty()) return true
        val seen = HashSet<String>()
        val stack = ArrayDeque(listOf(type))
        while (stack.isNotEmpty()) {
            val t = stack.removeLast()
            if (!seen.add(t)) continue
            if (t in targets) return true
            stack.addAll(supers[t].orEmpty())
        }
        return false
    }

    public companion object {
        /** Union of the per-file maps; a class defined twice keeps every supertype seen. */
        public fun of(maps: List<Map<String, List<String>>>): TlsHierarchy {
            val all = HashMap<String, MutableSet<String>>()
            maps.forEach { m -> m.forEach { (k, v) -> all.getOrPut(k) { sortedSetOf() } += v } }
            return TlsHierarchy(all.mapValues { it.value.toList() })
        }
    }
}

/**
 * Risky TLS code of v0.1 (§5.3 "Risky TLS code", A.16 small detection rules), from one [DexIndex]:
 * - TRUST_ALL: `checkServerTrusted` of a trust manager that is empty, only returns, only logs, only calls
 *   `checkValidity()`, or catches and drops the exception. Delegation to another trust manager is not flagged;
 *   `getAcceptedIssuers` is never looked at.
 * - HOSTNAME_ALL: a `HostnameVerifier.verify` that returns constant `true` (also an `invoke-custom` lambda whose body
 *   does); `new AllowAllHostnameVerifier()` or a subclass; a read of `SSLSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER`.
 * A body that only forwards to another method of this file (a D8 / Kotlin lambda class calling its `lambda$…` body)
 * is judged by that method. Findings in synthetic classes move to the owning method ([Attribution]); the stack is the
 * [SinkRules.TLS_STACK] placeholder until the TLS analyzer resolves it.
 */
public class TlsCodeDetector(private val index: DexIndex, private val usage: Usage = Usage.CALLED) {
    private val attribution = Attribution.of(index)

    /** Every judged finding with the supertypes its class must have; the caller resolves them ([resolve]). */
    public fun candidates(): List<TlsCodeCandidate> {
        val out = mutableListOf<TlsCodeCandidate>()
        fun add(code: String, loc: Location, type: String, anyOf: Set<String>) {
            attribution.locate(loc).forEach { l ->
                out += TlsCodeCandidate(CodeFinding(l, Attribution.codeHint(l.symbol), usage, Confidence.HIGH, SinkRules.ANALYZER, code, SinkRules.TLS_STACK), dotted(type), anyOf.map(::dotted))
            }
        }
        for ((type, info) in index.classes) {
            if (AccessFlags.INTERFACE.isSet(info.accessFlags)) continue
            methods(type, "checkServerTrusted").firstOrNull { (_, b) -> acceptsAll(b, MAX_FORWARD) }
                ?.let { (s, _) -> add(TRUST_ALL, Location(index.entry, s, null), type, TRUST_MANAGERS) }
            methods(type, "verify").firstOrNull { (_, b) -> returnsTrue(b, MAX_FORWARD) }
                ?.let { (s, _) -> add(HOSTNAME_ALL, Location(index.entry, s, null), type, VERIFIERS) }
        }
        index.lambdaSites.filter { it.samName == "verify" && it.implMethod?.let { m -> index.methodBodies[m] }?.let { b -> returnsTrue(b, MAX_FORWARD) } == true }
            .forEach { add(HOSTNAME_ALL, it.location, it.interfaceType, VERIFIERS) }
        // `new AllowAllHostnameVerifier()` and the field need no hierarchy; subclasses are found at their definition
        // ([allowAllSubclasses]), so a subclass in another DEX file is not missed either.
        index.instantiations.filter { it.type == ALLOW_ALL && !inApacheSsl(it.location) }.forEach { add(HOSTNAME_ALL, it.location, ALLOW_ALL, emptySet()) }
        index.fieldReads.filter { !inApacheSsl(it.location) }.forEach { add(HOSTNAME_ALL, it.location, ALLOW_ALL, emptySet()) }
        return out.distinct()
    }

    /** The findings that hold with this file's class hierarchy only (tests and single-DEX callers). */
    public fun findings(): List<CodeFinding> {
        val h = TlsHierarchy(localSupertypes(index))
        val subclasses = allowAllSubclasses(index.entry, index.classes.keys.map(::dotted), h, usage)
        return resolve(candidates(), h, subclasses)
    }

    /** The class's own methods named [name] that have a kept body, sorted by symbol. */
    private fun methods(type: String, name: String): List<Pair<String, MethodBody>> =
        index.methodBodies.filterKeys { it.startsWith("$type->$name(") }.toList()

    private fun inApacheSsl(loc: Location) = loc.symbol?.startsWith(APACHE_SSL) == true

    /** The method this body only forwards to (`invoke t; [move-result;] return`), if this file has its body. */
    private fun forward(b: MethodBody): MethodBody? {
        // Argument loads (CONST, OTHER) do not matter; only the control shape does.
        val ops = b.ops.filter { it.kind in SHAPE_KINDS }.filterNot { it.kind == OpKind.INVOKE && it.target.isIgnorable() }
        val invoke = ops.firstOrNull() ?: return null
        if (invoke.kind != OpKind.INVOKE || ops.drop(1).map { it.kind } !in FORWARD_TAILS) return null
        return invoke.target?.let { index.methodBodies[it] }
    }

    private fun acceptsAll(b: MethodBody, depth: Int): Boolean {
        if (depth > 0) forward(b)?.let { return acceptsAll(it, depth - 1) }
        val passive = b.ops.none { it.kind == OpKind.THROW } && b.ops.all { it.kind != OpKind.INVOKE || it.target.isPassiveTrust() }
        return passive || catchesAndDrops(b)
    }

    /**
     * A try range that covers a real check (an invoke other than logging) whose handler can reach a `return` without
     * passing a `throw` or another real check (A.16 "catches and drops").
     */
    private fun catchesAndDrops(b: MethodBody): Boolean = b.tries.any { t ->
        (t.start until minOf(t.end, b.ops.size)).any { b.ops[it].kind == OpKind.INVOKE && !b.ops[it].target.isPassiveTrust() } &&
            t.handlers.any { h -> returnsWithoutThrow(b, h.target) }
    }

    private fun returnsWithoutThrow(b: MethodBody, from: Int): Boolean {
        val seen = HashSet<Int>()
        val stack = ArrayDeque(listOf(from))
        while (stack.isNotEmpty()) {
            val i = stack.removeLast()
            if (i !in b.ops.indices || !seen.add(i)) continue
            val op = b.ops[i]
            when (op.kind) {
                OpKind.RETURN_VOID, OpKind.RETURN -> return true
                OpKind.THROW, OpKind.PAYLOAD -> Unit
                OpKind.INVOKE -> if (op.target.isPassiveTrust()) stack.addLast(i + 1)
                OpKind.GOTO -> stack.addAll(op.branches)
                OpKind.IF, OpKind.SWITCH -> {
                    stack.addAll(op.branches)
                    stack.addLast(i + 1)
                }
                else -> stack.addLast(i + 1)
            }
        }
        return false
    }

    /** Straight-line body (no branch, no throw), only logging calls, and every `return` gives a non-zero constant. */
    private fun returnsTrue(b: MethodBody, depth: Int): Boolean {
        if (depth > 0) forward(b)?.let { return returnsTrue(it, depth - 1) }
        val consts = HashMap<Int, Long>()
        var returns = 0
        for (op in b.ops) {
            when (op.kind) {
                OpKind.IF, OpKind.SWITCH, OpKind.GOTO, OpKind.THROW -> return false
                OpKind.INVOKE -> if (!op.target.isLogOrIgnorable()) return false
                OpKind.CONST -> op.register?.let { r -> consts[r] = op.literal ?: 0 }
                OpKind.RETURN -> {
                    if ((op.register?.let { consts[it] } ?: 0L) == 0L) return false
                    returns++
                }
                OpKind.RETURN_VOID -> return false
                else -> op.register?.let { consts.remove(it) }
            }
        }
        return returns > 0
    }

    private fun String?.isIgnorable() = this != null && IGNORABLE.any { startsWith(it) }
    private fun String?.isLog() = this != null && (LOG_PREFIXES.any { startsWith(it) } || PRINT_STACK_TRACE.matches(this))
    private fun String?.isLogOrIgnorable() = isLog() || isIgnorable()
    private fun String?.isPassiveTrust() = isLogOrIgnorable() || (this != null && CHECK_VALIDITY.any { startsWith(it) })

    public companion object {
        public const val TRUST_ALL: String = "TRUST_ALL"
        public const val HOSTNAME_ALL: String = "HOSTNAME_ALL"
        private const val MAX_FORWARD = 4
        private const val APACHE_SSL = "Lorg/apache/http/conn/ssl/"
        private const val APACHE_SSL_DOTTED = "org.apache.http.conn.ssl."
        private const val ALLOW_ALL = "Lorg/apache/http/conn/ssl/AllowAllHostnameVerifier;"

        /** Static fields whose read is an allow-all verifier; the indexer records reads of these only. */
        public val WATCHED_FIELDS: Set<String> = setOf("Lorg/apache/http/conn/ssl/SSLSocketFactory;->ALLOW_ALL_HOSTNAME_VERIFIER:Lorg/apache/http/conn/ssl/X509HostnameVerifier;")
        private val TRUST_MANAGERS = setOf("Ljavax/net/ssl/X509TrustManager;", "Ljavax/net/ssl/X509ExtendedTrustManager;")
        private val VERIFIERS = setOf("Ljavax/net/ssl/HostnameVerifier;", "Lorg/apache/http/conn/ssl/X509HostnameVerifier;")

        /** A.16 "only logs": `Log.*`, `PrintStream.print*`, `Throwable.printStackTrace`, `kotlin.io.ConsoleKt.println*`. */
        private val LOG_PREFIXES = listOf("Landroid/util/Log;->", "Ljava/io/PrintStream;->print", "Lkotlin/io/ConsoleKt;->println")
        private val PRINT_STACK_TRACE = Regex("^L[^;]+;->printStackTrace\\(\\)V$")
        private val CHECK_VALIDITY = listOf("Ljava/security/cert/X509Certificate;->checkValidity(")

        /** Kotlin parameter null checks: compiler output, not a certificate check. */
        private val IGNORABLE = listOf(
            "Lkotlin/jvm/internal/Intrinsics;->checkNotNullParameter(", "Lkotlin/jvm/internal/Intrinsics;->checkParameterIsNotNull(",
            "Lkotlin/jvm/internal/Intrinsics;->checkNotNull(", "Lkotlin/jvm/internal/Intrinsics;->checkNotNullExpressionValue(",
        )
        private val SHAPE_KINDS = setOf(OpKind.INVOKE, OpKind.MOVE_RESULT, OpKind.RETURN, OpKind.RETURN_VOID, OpKind.THROW, OpKind.IF, OpKind.GOTO, OpKind.SWITCH)
        private val FORWARD_TAILS = setOf(listOf(OpKind.RETURN_VOID), listOf(OpKind.MOVE_RESULT, OpKind.RETURN))

        /** Direct supertypes of every class defined in [index] (dotted), for [DexFacts.supertypes]. */
        public fun localSupertypes(index: DexIndex): Map<String, List<String>> =
            index.classes.keys.associate { dotted(it) to index.directSupertypes(it).map(::dotted) }.toSortedMap()

        /** The candidates that hold in [hierarchy], plus [extra], deduplicated and sorted. */
        public fun resolve(candidates: List<TlsCodeCandidate>, hierarchy: TlsHierarchy, extra: List<CodeFinding> = emptyList()): List<CodeFinding> =
            (candidates.filter { hierarchy.isOrExtends(it.type, it.anyOf) }.map { it.finding } + extra).distinct()
                .sortedWith(compareBy<CodeFinding>({ it.loc.file }, { it.loc.symbol ?: "" }, { it.loc.offset ?: -1 }, { it.code }))

        /**
         * Classes of DEX [entry] ([classes], dotted) that extend `AllowAllHostnameVerifier` in [hierarchy]: one
         * HOSTNAME_ALL each, located at the class (symbol = its descriptor). Classes of the Apache package itself are
         * skipped (a bundled copy of the library).
         */
        public fun allowAllSubclasses(entry: String, classes: Collection<String>, hierarchy: TlsHierarchy, usage: Usage): List<CodeFinding> {
            val target = listOf(dotted(ALLOW_ALL))
            return classes.filter { it != target[0] && !it.startsWith(APACHE_SSL_DOTTED) && hierarchy.isOrExtends(it, target) }.sorted().map { c ->
                val symbol = descriptor(c)
                CodeFinding(Location(entry, symbol, null), Attribution.codeHint(symbol), usage, Confidence.HIGH, SinkRules.ANALYZER, HOSTNAME_ALL, SinkRules.TLS_STACK)
            }
        }

        private fun dotted(t: String) = DexFactsBuilder.dotted(t)
        private fun descriptor(dotted: String) = "L${dotted.replace('.', '/')};"
    }
}
