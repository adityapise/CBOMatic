package dev.cbomatic.analyzers.native

import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.Knowledge
import dev.cbomatic.engine.knowledge.KnowledgeLoader
import dev.cbomatic.fixtures.ElfBuilder
import dev.cbomatic.fixtures.android.FakeContext
import dev.cbomatic.fixtures.android.MapArtifactView

object NativeTestSupport {
    val knowledge: Knowledge by lazy { KnowledgeLoader.bundled() }

    /** An ELF64 AArch64 (or ELF32 ARM) library with one read-only PT_LOAD of [strings]. */
    fun lib(vararg strings: String, is64: Boolean = true): ByteArray =
        ElfBuilder(is64 = is64, machine = if (is64) ElfBuilder.EM_AARCH64 else ElfBuilder.EM_ARM).rodata(*strings).build()

    fun apk(files: Map<String, ByteArray>): MapArtifactView = MapArtifactView(InputKind.APK, mapOf("" to files))

    /** One unit run with its own context, as in the engine. */
    class Run(val result: AnalyzerResult, val ctx: FakeContext)

    fun runAll(view: MapArtifactView, ctx: () -> FakeContext = { FakeContext(knowledge = knowledge) }): Map<String, Run> {
        val a = NativeAnalyzer()
        return a.units(view, ctx()).associate { u ->
            val c = ctx()
            u.key to Run(a.analyze(u, view, c), c)
        }.toSortedMap()
    }
}
