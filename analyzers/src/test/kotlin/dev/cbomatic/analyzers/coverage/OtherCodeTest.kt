package dev.cbomatic.analyzers.coverage

import dev.cbomatic.analyzers.coverage.CoverageTestSupport.ascii
import dev.cbomatic.analyzers.coverage.CoverageTestSupport.facts
import dev.cbomatic.analyzers.coverage.CoverageTestSupport.knowledge
import dev.cbomatic.analyzers.coverage.CoverageTestSupport.thresholds
import dev.cbomatic.analyzers.dex.DexAnalyzer
import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.CodeEntry
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.InputKind
import dev.cbomatic.engine.coverage.CoverageCalculator
import dev.cbomatic.engine.coverage.CoverageInput
import dev.cbomatic.engine.ingest.Ingest
import dev.cbomatic.engine.ingest.NestedOpener
import dev.cbomatic.engine.ingest.SplitSetInput
import dev.cbomatic.engine.ingest.ZipArtifactView
import dev.cbomatic.api.Limits
import dev.cbomatic.api.ObjectLimits
import dev.cbomatic.api.SplitPieceIdentity
import dev.cbomatic.api.SplitPieceInspector
import dev.cbomatic.fixtures.ZipBuilder
import java.nio.file.Files
import java.nio.file.Path
import org.junit.jupiter.api.io.TempDir
import dev.cbomatic.fixtures.android.FakeContext
import dev.cbomatic.fixtures.android.MapArtifactView
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** C19: code that is in the file but not in the usual place is named and never passed over. */
class OtherCodeTest {
    @TempDir
    lateinit var dir: Path

    private val dexHead = ascii("dex\n035") + byteArrayOf(0)
    private val elfHead = byteArrayOf(0x7f) + ascii("ELF") + byteArrayOf(2, 1, 1, 0)
    private val main = "classes.dex" to ByteArray(9000)

    private fun dex(size: Int) = dexHead.copyOf(size)

    private class Result(val signals: List<CoverageSignal>, val code: List<CodeEntry>, val level: CoverageLevel) {
        fun signal(code: String): CoverageSignal? = signals.singleOrNull { it.code == code }
    }

    private fun scan(view: ArtifactView): Result {
        val ctx = FakeContext(knowledge = knowledge)
        ctx.publish(DexAnalyzer.DEX_FACTS, facts("classes.dex"))
        val a = CoverageAnalyzer()
        val r = a.analyze(a.units(view, ctx).single(), view, ctx)
        val evidence = checkNotNull(r.coverageEvidence)
        val coverage = CoverageCalculator.compute(CoverageInput(evidence, r.coverageSignals, r.diagnostics), thresholds)
        return Result(coverage.signals, evidence.runtimeCode, coverage.level)
    }

    private fun apk(vararg files: Pair<String, ByteArray>) = MapArtifactView(InputKind.APK, mapOf("" to mapOf(main, *files)))

    @Test
    fun `a DEX file under another name is named, REDUCED, and counts as code not read`() {
        for (name in listOf("assets/plugin.dat", "assets/libplugin.so", "res/raw/p.bin", "plugin.png")) {
            val r = scan(apk(name to dex(1000)))
            val s = checkNotNull(r.signal("DEX-OTHER-NAME")) { "no signal for $name: ${r.signals}" }
            assertEquals(CoverageLevel.REDUCED, s.affects)
            assertEquals(listOf(name), s.entries)
            assertTrue(name in s.detail && s.detail.length < 512, s.detail)
            assertEquals(listOf(CodeEntry(name, 1000)), r.code)
            assertEquals(CoverageLevel.REDUCED, r.level)
        }
    }

    @Test
    fun `copies per ABI count once, and many long names stay within a detail`() {
        val r = scan(apk("lib/arm64-v8a/libp.so" to dex(1000), "lib/armeabi-v7a/libp.so" to dex(900)))
        assertEquals(listOf(CodeEntry("lib/arm64-v8a/libp.so", 1000)), r.code)
        assertEquals(2, r.signal("DEX-OTHER-NAME")!!.entries.size)
        val many = scan(apk(*Array(40) { "assets/${"x".repeat(300)}$it" to dex(16) })).signal("DEX-OTHER-NAME")!!
        assertTrue(many.detail.length < 512 && "and 37 more" in many.detail, many.detail)
    }

    @Test
    fun `what only looks a little like DEX gives nothing`() {
        val r = scan(
            apk(
                "assets/a" to ascii("dex\nabc") + byteArrayOf(0), "assets/b" to ascii("dex\n035x"), "assets/c" to ascii("dex"),
                "assets/d" to ByteArray(0), "assets/e.dex" to dex(100),
            ),
        )
        assertNull(r.signal("DEX-OTHER-NAME"), r.signals.toString())
        assertEquals(emptyList(), r.code)
        assertEquals(CoverageLevel.FULL, r.level)
    }

    private fun zipOf(vararg files: Pair<String, ByteArray>): ByteArray =
        ZipBuilder().apply { files.forEach { add(it.first, it.second) } }.build()

    /** Scans a real APK through ingest and the zip view, as the child does. */
    private fun packed(
        vararg files: Pair<String, ByteArray>, limits: Limits = FakeContext.DEFAULT_LIMITS,
        objects: ObjectLimits = FakeContext().objectLimits,
    ): Result {
        val zip = ZipBuilder.minimalApk().apply { files.forEach { add(it.first, it.second) } }
        return scanBytes(zip.build(), limits, objects)
    }

    private fun scanBytes(bytes: ByteArray, limits: Limits = FakeContext.DEFAULT_LIMITS, objects: ObjectLimits = FakeContext().objectLimits): Result {
        val apk = dir.resolve("app.apk").also { Files.write(it, bytes) }
        return Ingest.open(apk, limits, objects, dir.resolve("spill"), false).use { o ->
            val opener = NestedOpener(limits, objects, dir.resolve("spill"))
            scan(ZipArtifactView(o.archive, checkNotNull(o.result.kind), "app.apk", "00", o.result.skippedEntries, opener))
        }
    }

    @Test
    fun `a packed file with DEX code is named and its DEX bytes count as code not read`() {
        for (name in listOf("assets/plugin.jar", "assets/plugin.apk", "res/raw/data.bin")) {
            val r = packed(name to zipOf("classes.dex" to dex(700), "classes2.dex" to dex(300), "res/x.xml" to ByteArray(5000)))
            val s = checkNotNull(r.signal("DEX-IN-ARCHIVE")) { "no signal for $name: ${r.signals}" }
            assertEquals(CoverageLevel.REDUCED, s.affects)
            assertEquals(listOf(name), s.entries)
            assertTrue(name in s.detail && s.detail.length < 512, s.detail)
            assertEquals(listOf(CodeEntry(name, 1000)), r.code)
        }
    }

    @Test
    fun `a packed file with only class files is a note`() {
        val r = packed("assets/rome-utils-1.18.0.jar" to zipOf("com/rometools/A.class" to ByteArray(40), "META-INF/MANIFEST.MF" to ByteArray(9)))
        val s = checkNotNull(r.signal("CLASSES-IN-ARCHIVE")) { r.signals.toString() }
        assertNull(s.affects)
        assertEquals(listOf("assets/rome-utils-1.18.0.jar"), s.entries)
        assertTrue("Android cannot run" in s.detail, s.detail)
        assertEquals(emptyList(), r.code)
    }

    @Test
    fun `packed files without code give nothing, and a packed file inside one is not opened`() {
        val inner = zipOf("classes.dex" to dex(100))
        val r = packed("assets/data.zip" to zipOf("a.txt" to ByteArray(10)), "assets/outer.zip" to zipOf("inner.jar" to inner), "assets/empty.zip" to zipOf())
        assertTrue(r.signals.none { "ARCHIVE" in it.code }, r.signals.toString())
    }

    @Test
    fun `a damaged packed file is named, never passed over`() {
        val good = zipOf("classes.dex" to dex(100))
        val r = packed("assets/cut.jar" to good.copyOf(good.size / 2), "assets/junk.jar" to byteArrayOf(0x50, 0x4b, 3, 4) + ByteArray(60) { 7 })
        val s = checkNotNull(r.signal("ARCHIVE-NOT-LISTED")) { r.signals.toString() }
        assertEquals(CoverageLevel.REDUCED, s.affects)
        assertEquals(listOf("assets/cut.jar", "assets/junk.jar"), s.entries)
    }

    @Test
    fun `the limits of nested archives stop a hostile one`() {
        val jar = zipOf("classes.dex" to dex(100))
        val two = arrayOf("assets/a.jar" to jar, "assets/b.jar" to jar)
        val count = packed(*two, objects = FakeContext().objectLimits.copy(nestedArchivesTotal = 1))
        assertEquals(listOf("assets/b.jar"), count.signal("ARCHIVE-NOT-LISTED")!!.entries)
        val depth = packed(*two, limits = FakeContext.DEFAULT_LIMITS.copy(maxDepth = 1))
        assertEquals(2, depth.signal("ARCHIVE-NOT-LISTED")!!.entries.size)
        // Three entries of the APK itself leave room for the entries of one more list, not of two.
        val big = zipOf(*Array(8) { "f$it" to ByteArray(1) })
        val entries = packed("assets/a.jar" to big, "assets/b.jar" to big, limits = FakeContext.DEFAULT_LIMITS.copy(maxEntries = 12))
        assertEquals(listOf("assets/b.jar"), entries.signal("ARCHIVE-NOT-LISTED")!!.entries)
    }

    /** [zip] with the uncompressed size of every ZIP64 directory field (entries added with `zip64 = true`) set to [size]. */
    private fun stateSizes(zip: ByteArray, size: Long): ByteArray {
        val header = byteArrayOf(1, 0, 24, 0)
        val out = zip.copyOf()
        for (at in 0..zip.size - header.size - 24) {
            if (!zip.copyOfRange(at, at + header.size).contentEquals(header)) continue
            for (i in 0 until Long.SIZE_BYTES) out[at + header.size + i] = (size ushr (8 * i)).toByte()
        }
        return out
    }

    private val noise = dexHead + Random(19).nextBytes(20_000)
    private val noisePacked = ZipBuilder.deflate(noise).size.toLong()

    private fun stating(vararg names: String, size: Long): ByteArray = stateSizes(
        ZipBuilder().apply { names.forEach { add(it, noise) { zip64 = true; dataDescriptor = true } } }.build(), size,
    )

    @Test
    fun `a stated size beyond what deflate can give is cut to it, and no sum overflows`() {
        for (names in listOf(listOf("classes.dex"), listOf("classes.dex", "classes2.dex"))) {
            val r = packed("assets/p.jar" to stating(*names.toTypedArray(), size = Long.MAX_VALUE))
            assertEquals(listOf(CodeEntry("assets/p.jar", names.size * noisePacked * 1032)), r.code)
            assertEquals(CoverageLevel.MINIMAL, r.level)
        }
    }

    @Test
    fun `a stated size below the packed bytes does not hide code`() {
        val r = packed("assets/p.jar" to stating("classes.dex", size = 1))
        assertEquals(listOf(CodeEntry("assets/p.jar", noisePacked)), r.code)
        assertEquals(CoverageLevel.MINIMAL, r.level)
    }

    @Test
    fun `the stated size of a DEX under another name is held to the same bounds`() {
        // Too small: both headers agree on it. Too large: only a data descriptor entry can be opened with such a size.
        val low = ZipBuilder.minimalApk().add("assets/plugin.dat", noise) { localUncompressedSize = 9; cdUncompressedSize = 9 }.build()
        assertEquals(listOf(CodeEntry("assets/plugin.dat", noisePacked)), scanBytes(low).code)
        val high = ZipBuilder.minimalApk().add("assets/plugin.dat", noise) { zip64 = true; dataDescriptor = true }.build()
        assertEquals(listOf(CodeEntry("assets/plugin.dat", noisePacked * 1032)), scanBytes(stateSizes(high, Long.MAX_VALUE)).code)
    }

    @Test
    fun `a packed file with a record that is left out is named, and its other DEX names are kept`() {
        val jar = ZipBuilder().add("classes.dex", dex(100)) { localUncompressedSize = 99 }.add("classes2.dex", dex(300)).build()
        val alone = ZipBuilder().add("classes.dex", dex(100)) { localUncompressedSize = 99 }.add("a.txt", ByteArray(3)).build()
        val r = packed("assets/half.jar" to jar, "assets/lost.jar" to alone)
        val s = checkNotNull(r.signal("ARCHIVE-NOT-LISTED")) { r.signals.toString() }
        assertEquals(CoverageLevel.REDUCED, s.affects)
        assertEquals(listOf("assets/half.jar", "assets/lost.jar"), s.entries)
        assertEquals(listOf("assets/half.jar"), r.signal("DEX-IN-ARCHIVE")!!.entries)
        assertEquals(listOf(CodeEntry("assets/half.jar", 300)), r.code)
    }

    @Test
    fun `a packed file that Android reads despite a flaw is not called damaged`() {
        val preamble = ZipBuilder().add("a.txt", ByteArray(3)).apply { trailing = ByteArray(5) }.build()
        val twice = ZipBuilder().add("a.txt", ByteArray(3)).add("a.txt", ByteArray(3)).build()
        val r = packed("assets/trail.jar" to preamble, "assets/twice.jar" to twice)
        assertNull(r.signal("ARCHIVE-NOT-LISTED"), r.signals.toString())
    }

    @Test
    fun `an empty ZIP with a comment holds nothing`() {
        // ZipBuilder cannot be used without entries here: this is the end record alone, with a comment.
        val end = byteArrayOf(0x50, 0x4b, 5, 6) + ByteArray(16) + byteArrayOf(4, 0) + ascii("note")
        val r = packed("assets/empty.zip" to end)
        assertTrue(r.signals.none { "ARCHIVE" in it.code }, r.signals.toString())
        // A count of 0 with records behind it is not empty.
        val lying = ZipBuilder().add("classes.dex", dex(100)).apply { eocdEntryCount = 0 }.build()
        assertEquals(listOf("assets/lying.zip"), packed("assets/lying.zip" to lying).signal("ARCHIVE-NOT-LISTED")!!.entries)
    }

    @Test
    fun `AAB files outside the modules never reach a phone, and a module is still searched`() {
        val r = scan(
            MapArtifactView(
                InputKind.AAB,
                mapOf(
                    "" to mapOf(
                        "BUNDLE-METADATA/com.android.tools.build.debugsymbols/arm64-v8a/libx.so.sym" to elfHead,
                        "BUNDLE-METADATA/x/plugin.dat" to dex(100),
                    ),
                    "base/" to mapOf("dex/classes.dex" to ByteArray(9000), "assets/plugin.dat" to dex(100)),
                ),
            ),
        )
        assertNull(r.signal("ELF-OTHER-NAME"), r.signals.toString())
        assertEquals(listOf("base/assets/plugin.dat"), r.signal("DEX-OTHER-NAME")!!.entries)
    }

    @Test
    fun `the jars that a library scan reads are not code under another name`() {
        val jar = zipOf("com/example/A.class" to byteArrayOf(-54, -2, -70, -66, 0, 0, 0, 52))
        val aar = ZipBuilder().add("AndroidManifest.xml", ascii("<manifest package=\"a.b\"/>")).add("classes.jar", jar).add("libs/x.jar", zipOf("com/example/B.class" to byteArrayOf(-54, -2, -70, -66, 0, 0, 0, 52)))
            .add("lint.jar", jar)
        val path = dir.resolve("a.aar").also { Files.write(it, aar.build()) }
        val r = Ingest.open(path, FakeContext.DEFAULT_LIMITS, FakeContext().objectLimits, dir.resolve("spill"), false).use { o ->
            val opener = NestedOpener(FakeContext.DEFAULT_LIMITS, FakeContext().objectLimits, dir.resolve("spill"))
            scan(ZipArtifactView(InputKind.AAR, "a.aar", "00", o.containers, o.result.skippedEntries, opener))
        }
        assertTrue(r.signals.none { "ARCHIVE" in it.code || it.code.endsWith("-OTHER-NAME") }, r.signals.toString())
    }

    @Test
    fun `the pieces of a split set are not code under another name`() {
        val pieces = listOf("base.apk", "split_x.apk").map { n -> dir.resolve(n).also { Files.write(it, ZipBuilder.minimalApk().build()) } }
        val inspector = SplitPieceInspector { v, _ ->
            SplitPieceIdentity("a.b", 1, "x".takeIf { v.fileName != "base.apk" }, emptyList(), emptyList(), false, emptyList())
        }
        val r = Ingest.openSet(SplitSetInput(pieces, "set", emptyList()), FakeContext.DEFAULT_LIMITS, FakeContext().objectLimits, false, inspector).use { o ->
            val opener = NestedOpener(FakeContext.DEFAULT_LIMITS, FakeContext().objectLimits, dir.resolve("spill"))
            scan(ZipArtifactView(InputKind.SPLIT_SET, "set", "00", o.containers, o.result.skippedEntries, opener))
        }
        assertTrue(r.signals.none { "ARCHIVE" in it.code || it.code.endsWith("-OTHER-NAME") }, r.signals.toString())
    }

    @Test
    fun `an ELF file under another name is a note only`() {
        val r = scan(apk("assets/native.bin" to elfHead.copyOf(100), "lib/arm64-v8a/libok.so" to elfHead.copyOf(100)))
        val s = checkNotNull(r.signal("ELF-OTHER-NAME")) { r.signals.toString() }
        assertNull(s.affects)
        assertEquals(listOf("assets/native.bin"), s.entries)
        assertEquals(CoverageLevel.FULL, r.level)
    }

    @Test
    fun `a library keeps its class files and native libraries`() {
        val files = mapOf("com/example/A.class" to byteArrayOf(-54, -2, -70, -66, 0, 0, 0, 52), "jni/arm64-v8a/libok.so" to elfHead)
        val r = scan(MapArtifactView(InputKind.AAR, mapOf("" to files)))
        assertTrue(r.signals.none { it.code.endsWith("-OTHER-NAME") || it.code.endsWith("-IN-ARCHIVE") }, r.signals.toString())
    }

    @Test
    fun `JavaScript outside the known folders is one note with the count`() {
        val js = ascii("var x = CryptoJS.DES.encrypt(a, b);")
        val r = scan(
            apk("assets/js/app.min.js" to js, "assets/other.JS" to js, "assets/www/known.js" to js, "assets/index.android.bundle" to js),
        )
        val s = checkNotNull(r.signal("JS-OTHER-FOLDER")) { r.signals.toString() }
        assertNull(s.affects)
        assertEquals(listOf("assets/js/app.min.js", "assets/other.JS"), s.entries)
        assertTrue(s.detail.startsWith("2 JavaScript file(s)"), s.detail)
    }
}
