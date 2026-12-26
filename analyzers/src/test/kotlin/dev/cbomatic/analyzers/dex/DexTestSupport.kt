package dev.cbomatic.analyzers.dex

import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.api.InputKind
import dev.cbomatic.fixtures.android.DexBuilder
import dev.cbomatic.fixtures.android.FakeContext
import dev.cbomatic.fixtures.android.MapArtifactView

object DexTestSupport {
    val simple: ByteArray by lazy { DexBuilder.dex(DexBuilder.cls("Lcom/bank/A;")) }

    fun dex(vararg names: String): ByteArray = DexBuilder.dex(*names.map { DexBuilder.cls(it) }.toTypedArray())

    fun apk(files: Map<String, ByteArray>): MapArtifactView = MapArtifactView(InputKind.APK, mapOf("" to files))

    /** One result and the facts of each unit, keyed by unit key; every unit gets its own context, as in the engine. */
    class UnitRun(val result: AnalyzerResult, val facts: List<DexFacts>)

    fun runAll(view: MapArtifactView, ctx: () -> FakeContext = { FakeContext() }): Map<String, UnitRun> {
        val a = DexAnalyzer()
        return a.units(view, FakeContext()).associate { u ->
            val c = ctx()
            u.key to UnitRun(a.analyze(u, view, c), c.facts(DexAnalyzer.DEX_FACTS))
        }.toSortedMap()
    }
}
