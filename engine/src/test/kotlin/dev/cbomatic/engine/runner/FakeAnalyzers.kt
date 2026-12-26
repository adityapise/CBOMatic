package dev.cbomatic.engine.runner

import dev.cbomatic.api.AnalysisContext
import dev.cbomatic.api.Analyzer
import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.FactKey
import dev.cbomatic.api.Platform
import dev.cbomatic.api.WorkUnit
import dev.cbomatic.fixtures.ZipBuilder
import java.nio.file.Files
import java.nio.file.Path

/**
 * Test-only analyzers, loaded by the child through META-INF/services. Each runs only when the input file name
 * contains its token (owner decision P03a), so one test input picks the behaviour.
 */
abstract class FakeAnalyzer(final override val id: String, private val token: String) : Analyzer {
    override val version: Int = 1
    override val platforms: Set<Platform> = setOf(Platform.ANDROID)
    override val requires: Set<FactKey<*>> = emptySet()
    override val produces: Set<FactKey<*>> = emptySet()

    override fun accepts(a: ArtifactView): Boolean = a.fileName.contains(token)

    override fun units(a: ArtifactView, ctx: AnalysisContext): List<WorkUnit> = listOf(unit("classes.dex"), unit("classes2.dex"))

    protected fun unit(path: String): WorkUnit = WorkUnit(id, path, listOf(EntryRef("", path, 1, 1, 8, 0)), weightBytes = 1)

    protected fun ok(unit: WorkUnit): AnalyzerResult =
        AnalyzerResult(emptyList(), listOf(CoverageSignal("DONE-$id", unit.key, null, emptyList())), emptyList())
}

/** Always succeeds: proves other units are kept. */
class OkAnalyzer : FakeAnalyzer("fake-ok", "") {
    override fun analyze(unit: WorkUnit, a: ArtifactView, ctx: AnalysisContext): AnalyzerResult = ok(unit)
}

/** Throws on classes2.dex. */
class ThrowingAnalyzer : FakeAnalyzer("fake-throw", "case-throw") {
    override fun analyze(unit: WorkUnit, a: ArtifactView, ctx: AnalysisContext): AnalyzerResult {
        check(unit.key != "classes2.dex") { "boom with a secret path C:/Users/someone/secret" }
        return ok(unit)
    }
}

/** Infinite recursion on classes2.dex. */
class StackOverflowAnalyzer : FakeAnalyzer("fake-so", "case-so") {
    private fun recurse(n: Long): Long = recurse(n + 1) + 1

    override fun analyze(unit: WorkUnit, a: ArtifactView, ctx: AnalysisContext): AnalyzerResult {
        if (unit.key == "classes2.dex") recurse(0)
        return ok(unit)
    }
}

/** Allocates until the child heap is gone, on classes2.dex. */
class OomAnalyzer : FakeAnalyzer("fake-oom", "case-oom") {
    override fun analyze(unit: WorkUnit, a: ArtifactView, ctx: AnalysisContext): AnalyzerResult {
        if (unit.key == "classes2.dex") {
            val hold = ArrayList<ByteArray>()
            while (true) hold += ByteArray(1 shl 20)
        }
        return ok(unit)
    }
}

/** Starts a long-lived grandchild process, logs its pid, then sleeps forever on classes2.dex. */
class SleepingAnalyzer : FakeAnalyzer("fake-sleep", "case-sleep") {
    override fun analyze(unit: WorkUnit, a: ArtifactView, ctx: AnalysisContext): AnalyzerResult {
        if (unit.key == "classes2.dex") {
            val java = ProcessHandle.current().info().command().orElseThrow()
            val gc = ProcessBuilder(java, "-cp", System.getProperty("java.class.path"), Sleeper::class.java.name).start()
            System.err.println("grandchild-pid ${gc.pid()}")
            System.err.flush()
            while (true) Thread.sleep(60_000)
        }
        return ok(unit)
    }
}

/** Grandchild main: sleeps for 10 minutes. */
object Sleeper {
    @JvmStatic
    fun main(args: Array<String>) {
        Thread.sleep(600_000)
    }
}

val TEST_FACT: FactKey<String> = FactKey("test.fact", String::class)

/** Publishes a fact, then throws: the fact must be withdrawn. */
class PublishThenThrowAnalyzer : FakeAnalyzer("fake-pub", "case-facts") {
    override val produces: Set<FactKey<*>> = setOf(TEST_FACT)

    override fun units(a: ArtifactView, ctx: AnalysisContext): List<WorkUnit> = listOf(unit("AndroidManifest.xml"))

    override fun analyze(unit: WorkUnit, a: ArtifactView, ctx: AnalysisContext): AnalyzerResult {
        ctx.publish(TEST_FACT, "value")
        error("fails after publishing")
    }
}

/** Runs in a later phase and reports whether it saw [TEST_FACT]. */
class FactReaderAnalyzer : FakeAnalyzer("fake-reader", "case-facts") {
    override val requires: Set<FactKey<*>> = setOf(TEST_FACT)

    override fun units(a: ArtifactView, ctx: AnalysisContext): List<WorkUnit> = listOf(unit("classes.dex"))

    override fun analyze(unit: WorkUnit, a: ArtifactView, ctx: AnalysisContext): AnalyzerResult {
        val seen = if (ctx.fact(TEST_FACT) == null) "FACT-ABSENT" else "FACT-SEEN"
        return AnalyzerResult(emptyList(), listOf(CoverageSignal(seen, unit.key, null, emptyList())), emptyList())
    }
}

/** Writes a minimal valid APK named like an input (the name picks the fake analyzers). */
fun inputFile(dir: Path, name: String): Path = dir.resolve(name).also { Files.write(it, ZipBuilder.minimalApk().build()) }
