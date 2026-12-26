package dev.cbomatic.engine.ingest

import dev.cbomatic.api.AnalysisContext
import dev.cbomatic.api.AnalysisOptions
import dev.cbomatic.api.Analyzer
import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.FactKey
import dev.cbomatic.api.Platform
import dev.cbomatic.api.WorkUnit
import dev.cbomatic.engine.child.RunSettings
import dev.cbomatic.engine.child.UnitScheduler
import dev.cbomatic.engine.ingest.IngestTestSupport.limits
import dev.cbomatic.engine.ingest.IngestTestSupport.open
import dev.cbomatic.engine.ingest.IngestTestSupport.write
import dev.cbomatic.engine.runner.ChildJvmRunner
import dev.cbomatic.engine.runner.OutputAsserts
import dev.cbomatic.engine.runner.PrivateTempDirProvider
import dev.cbomatic.engine.runner.SpoolWriter
import dev.cbomatic.engine.runner.TestOptions
import dev.cbomatic.fixtures.PbBuilder
import dev.cbomatic.fixtures.ZipBuilder
import java.nio.file.Files
import java.nio.file.Path
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.io.TempDir
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class NestedArchiveTest {
    @TempDir
    lateinit var dir: Path

    @Test
    fun `depth 4 is a clean LIMIT-DEPTH signal, not a recursion error`() {
        var bytes = ZipBuilder.minimalApk().build()
        repeat(3) { bytes = ZipBuilder.minimalApk().add("inner.zip", bytes, ZipBuilder.STORED).build() }
        open(write(dir, bytes, "deep.apk")).use { o ->
            val opener = NestedOpener(limits(), IngestTestSupport.objectLimits, dir.resolve("spill"))
            var parent = o.archive
            var label = "inner.zip"
            for (depth in 2..3) {
                parent = opener.open(parent, parent["inner.zip"]!!, depth, label)!!
                label = "$label!/inner.zip"
            }
            assertNull(opener.open(parent, parent["inner.zip"]!!, 4, label))
            val s = opener.signals.single()
            assertEquals(Triple("LIMIT-HIT", "LIMIT-DEPTH", listOf("inner.zip!/inner.zip!/inner.zip")), Triple(s.code, s.detail, s.entries))
        }
    }

    @Test
    fun `the nested-archive count is limited`() {
        val z = ZipBuilder.minimalApk().add("a.zip", ZipBuilder.minimalApk().build()).add("b.zip", ZipBuilder.minimalApk().build())
        open(write(dir, z)).use { o ->
            val opener = NestedOpener(limits(), IngestTestSupport.objectLimits.copy(nestedArchivesTotal = 1), null)
            opener.open(o.archive, o.archive["a.zip"]!!, 2, "a.zip")!!.close()
            assertNull(opener.open(o.archive, o.archive["b.zip"]!!, 2, "b.zip"))
            assertEquals("LIMIT-NESTED", opener.signals.single().detail)
        }
    }

    private fun bigApks(): Path {
        val split = ZipBuilder.minimalApk().add("assets/big.bin", ByteArray((NestedOpener.IN_MEMORY_BYTES + (1 shl 20)).toInt()), ZipBuilder.STORED).build()
        val z = ZipBuilder().add("toc.pb", PbBuilder.toc(listOf("splits/base-master.apk"))).add("splits/base-master.apk", split, ZipBuilder.STORED)
        return write(dir, z, "big.apks")
    }

    @Test
    fun `a nested APK over 64 MB is spilled under its content hash and read from there`() {
        val spill = dir.resolve("tmp/nested")
        open(bigApks(), spill = spill).use { o ->
            val files = Files.list(spill).use { s -> s.map { it.fileName.toString() }.toList() }
            assertEquals(1, files.size)
            assertTrue(Regex("^[0-9a-f]{64}\\.zip$").matches(files.single()), files.toString())
            val v = ZipArtifactView(o.result.kind!!, "big.apks", "00", o.containers, o.result.skippedEntries)
            val dex = v.entries().first { it.display == "splits/base-master.apk!/classes.dex" }
            assertEquals(108, v.bytes(dex, 1_000).size)
        }
    }

    @Test
    fun `a spilled file removed during the scan gives CBM-W002, not a generic FAILED`() {
        val spill = dir.resolve("tmp/nested")
        open(bigApks(), spill = spill).use { o ->
            Files.list(spill).use { s -> s.toList() }.forEach { Files.delete(it) }
            val v = ZipArtifactView(o.result.kind!!, "big.apks", "00", o.containers, o.result.skippedEntries)
            val dex = v.entries().first { it.display == "splits/base-master.apk!/classes.dex" }
            assertEquals("splits/base-master.apk", assertFailsWith<TempFileUnavailableException> { v.bytes(dex, 1_000) }.entry)
            val reader = object : Analyzer {
                override val id = "reader"
                override val version = 1
                override val platforms = setOf(Platform.ANDROID)
                override val requires = emptySet<FactKey<*>>()
                override val produces = emptySet<FactKey<*>>()
                override fun accepts(a: ArtifactView) = true
                override fun units(a: ArtifactView, ctx: AnalysisContext) = listOf(WorkUnit(id, dex.display, listOf(dex), dex.size))
                override fun analyze(unit: WorkUnit, a: ArtifactView, ctx: AnalysisContext): AnalyzerResult {
                    a.bytes(unit.entries.single(), 1_000)
                    return AnalyzerResult(emptyList(), emptyList(), emptyList())
                }
            }
            val s = TestOptions.defaults.settings()
            val rs = RunSettings(TestOptions.tool, AnalysisOptions(emptyList(), false, false, "unknown", null), s.limits, s.budgets, s.objectLimits, s.thresholds, TestOptions.asOf, 1)
            val scheduler = UnitScheduler(rs, SpoolWriter(dir.resolve("spool"), s.budgets.spoolBytesTotal)) { }
            val d = scheduler.run(scheduler.phases(listOf(reader)), scheduler.plan(listOf(reader), v), v).results.single().diagnostics.single()
            assertEquals("CBM-W002 FAILED [splits/base-master.apk!/classes.dex]", "${d.code} ${d.status} ${d.affectedFiles}")
            assertFalse(d.toString().contains(dir.toString()), "no temp path in the diagnostic")
        }
    }

    @Tag("slow")
    @Test
    fun `end to end - the spilled file lives in the private temp dir and is gone after the scan`() {
        val base = Files.createDirectories(dir.resolve("base"))
        val out = dir.resolve("out")
        val r = ChildJvmRunner(tempDirs = PrivateTempDirProvider(base)).run(TestOptions.run(bigApks(), out))
        assertEquals(0, r.exitCode)
        assertEquals(0L, Files.list(base).use { it.count() }, "temp base must be empty after the scan")
        OutputAsserts.assertNoAbsolutePaths(out, dir)
    }
}
