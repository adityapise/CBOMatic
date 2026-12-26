package dev.cbomatic.analyzers.dex.sinks

import dev.cbomatic.analyzers.dex.CallSite
import dev.cbomatic.analyzers.dex.InvokeKind
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.Location
import dev.cbomatic.api.RawFinding
import dev.cbomatic.fixtures.android.FakeContext

/** Builds one method's fake CallSite IR: each call gets the next instruction index; [on] / [from] give object links. */
class Ir(private val symbol: String = "Lcom/bank/Crypto;->m()V", private val file: String = "classes.dex") {
    val sites = mutableListOf<CallSite>()
    private var next = 0

    fun c(v: String): ArgValue = ArgValue.Const(v)

    val rt: ArgValue = ArgValue.Runtime

    /** A static call; returns its index (the "object" it makes). */
    fun static(owner: String, name: String, desc: String, vararg args: ArgValue, origins: List<Int?> = args.map { null }): Int =
        add(owner, name, desc, args.toList(), InvokeKind.STATIC, origins)

    /** `new T(args)`: the `<init>` call; returns its index. */
    fun new(owner: String, desc: String, vararg args: ArgValue, origins: List<Int?> = args.map { null }): Int =
        add(owner, "<init>", desc, listOf(ArgValue.Runtime) + args, InvokeKind.DIRECT, listOf(null) + origins)

    /** `receiver.name(args)` on the object made at [on]; returns its index (its result, if any). */
    fun call(on: Int?, owner: String, name: String, desc: String, vararg args: ArgValue, origins: List<Int?> = args.map { null }): Int =
        add(owner, name, desc, listOf(ArgValue.Runtime) + args, InvokeKind.VIRTUAL, listOf(on) + origins)

    private fun add(owner: String, name: String, desc: String, args: List<ArgValue>, kind: InvokeKind, origins: List<Int?>): Int {
        val i = next++
        sites += CallSite(owner, name, desc, args, Location(file, symbol, (i * 3).toLong()), kind, emptyList(), i, origins)
        return i
    }

    fun run(): List<RawFinding> = SinkRules(FakeContext.BUNDLED_THRESHOLDS.android).findings(sites)

    fun alg(): AlgorithmUse = run().filterIsInstance<AlgorithmUse>().single()

    companion object {
        const val S = "Ljava/lang/String;"
        const val GI = "($S)"
    }
}
