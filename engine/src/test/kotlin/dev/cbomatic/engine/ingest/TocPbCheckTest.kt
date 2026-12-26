package dev.cbomatic.engine.ingest

import dev.cbomatic.api.InputKind
import dev.cbomatic.engine.ingest.IngestTestSupport.open
import dev.cbomatic.engine.ingest.IngestTestSupport.rejected
import dev.cbomatic.engine.ingest.IngestTestSupport.write
import dev.cbomatic.fixtures.PbBuilder
import dev.cbomatic.fixtures.ZipBuilder
import java.nio.file.Path
import org.junit.jupiter.api.io.TempDir
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class TocPbCheckTest {
    @TempDir
    lateinit var dir: Path

    private val split = ZipBuilder.minimalApk().build()

    private fun apks(toc: ByteArray?, vararg apks: String, configure: ZipBuilder.() -> Unit = {}): Path {
        val z = ZipBuilder()
        toc?.let { z.add("toc.pb", it) }
        apks.forEach { z.add(it, split, ZipBuilder.STORED) }
        if (toc == null) z.add("toc.pb", byteArrayOf(0x0A, 0x7F, 0x01))
        return write(dir, z.apply(configure), "set${apks.size}-${toc?.size}.apks")
    }

    @Test
    fun `a split missing from the archive gives CBM-W007 and SPLITS-MISSING`() {
        val p = apks(PbBuilder.toc(listOf("splits/base-master.apk", "splits/base-arm64_v8a.apk", "splits/base-xxhdpi.apk")), "splits/base-master.apk", "splits/base-xxhdpi.apk")
        open(p).use { o ->
            assertEquals(
                listOf(
                    "CBM-W007 - parts of the split app are missing from the .apks set or split set: splits/base-arm64_v8a.apk. " +
                        "Pass the complete .apks set, or every split APK of the installed app.",
                ),
                o.result.warnings,
            )
            val s = o.result.signals.single { it.code == "SPLITS-MISSING" }
            assertEquals("REDUCED" to listOf("splits/base-arm64_v8a.apk"), s.affects!!.name to s.entries)
            assertEquals(listOf("", "splits/base-master.apk", "splits/base-xxhdpi.apk"), o.result.containers)
        }
    }

    @Test
    fun `a complete set has no warning and every split is a container of one view`() {
        val p = apks(PbBuilder.toc(listOf("splits/base-master.apk"), listOf("splits/base-master_2.apk")), "splits/base-master.apk", "splits/base-master_2.apk")
        open(p).use { o ->
            assertEquals(InputKind.APKS, o.result.kind)
            assertEquals(emptyList(), o.result.warnings)
            val v = ZipArtifactView(o.result.kind!!, "set.apks", "00", o.containers, o.result.skippedEntries)
            val displays = v.entries().map { it.display }
            assertTrue("splits/base-master.apk!/classes.dex" in displays, displays.toString())
            assertTrue("toc.pb" in displays)
            assertTrue(displays.none { it == "splits/base-master.apk" }, "inner APKs are containers, not entries")
            val dex = v.entries().first { it.display == "splits/base-master_2.apk!/classes.dex" }
            assertTrue(v.bytes(dex, 1_000).copyOf(4).contentEquals("dex\n".toByteArray()))
        }
    }

    @Test
    fun `without splits the universal APK is scanned and standalones never are`() {
        val p = apks(PbBuilder.toc(listOf("universal.apk"), listOf("standalones/standalone-x86.apk")), "universal.apk", "standalones/standalone-x86.apk")
        open(p).use { o -> assertEquals(listOf("", "universal.apk"), o.result.containers) }
    }

    @Test
    fun `an unreadable toc_pb is a signal and the present splits are still scanned`() {
        open(apks(null, "splits/base-master.apk")).use { o ->
            assertTrue(o.result.signals.any { it.code == "TOC-UNREADABLE" && it.affects!!.name == "REDUCED" })
            assertEquals(listOf("", "splits/base-master.apk"), o.result.containers)
        }
    }

    @Test
    fun `a split Android would refuse makes the set CBM-E005, naming the split`() {
        val bad = ZipBuilder.minimalApk().add("classes.dex", ByteArray(4)).build()
        val p = write(dir, ZipBuilder().add("toc.pb", PbBuilder.toc(listOf("splits/base-master.apk"))).add("splits/base-master.apk", bad, ZipBuilder.STORED), "bad.apks")
        val e = rejected(p, "CBM-E005", "ZIP-DUPLICATE")
        assertTrue(e.message!!.contains("in splits/base-master.apk"))
        open(p, force = true).use { o ->
            assertTrue(o.result.anomalousInput)
            assertTrue(o.result.signals.any { it.detail == "ZIP-DUPLICATE" && it.entries == listOf("splits/base-master.apk!/classes.dex") })
        }
    }

    @Test
    fun `AAB modules are folder containers shown as base-slash-path`() {
        val z = ZipBuilder().add("BundleConfig.pb", PbBuilder.bundleConfig())
            .add("base/manifest/AndroidManifest.xml", byteArrayOf(10)).add("base/dex/classes.dex", ByteArray(8))
            .add("pay/manifest/AndroidManifest.xml", byteArrayOf(10)).add("pay/dex/classes.dex", ByteArray(8))
            .add("BUNDLE-METADATA/x/y.bin", ByteArray(1))
        open(write(dir, z, "app.aab")).use { o ->
            assertEquals(listOf("", "base/", "pay/"), o.result.containers)
            val v = ZipArtifactView(o.result.kind!!, "app.aab", "00", o.containers, o.result.skippedEntries)
            assertEquals(
                listOf("BUNDLE-METADATA/x/y.bin", "BundleConfig.pb", "base/dex/classes.dex", "base/manifest/AndroidManifest.xml",
                    "pay/dex/classes.dex", "pay/manifest/AndroidManifest.xml"),
                v.entries().map { it.display },
            )
            assertEquals("base/" to "dex/classes.dex", v.entries().first { it.display == "base/dex/classes.dex" }.let { it.container to it.path })
        }
    }
}
