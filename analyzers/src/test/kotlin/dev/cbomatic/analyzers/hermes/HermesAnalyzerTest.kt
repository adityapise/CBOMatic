package dev.cbomatic.analyzers.hermes

import dev.cbomatic.analyzers.coverage.CoverageTestSupport
import dev.cbomatic.analyzers.hermes.HbcImage.Fn
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.engine.coverage.CoverageCalculator
import dev.cbomatic.engine.coverage.CoverageInput
import dev.cbomatic.fixtures.android.FakeContext
import dev.cbomatic.fixtures.HbcBomb
import dev.cbomatic.fixtures.android.MapArtifactView
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.zip.GZIPInputStream
import kotlin.io.path.name
import kotlin.io.path.readBytes
import kotlin.streams.asSequence
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class HermesAnalyzerTest {
    private fun context(limit: Long = 128L shl 20) = FakeContext(knowledge = CoverageTestSupport.knowledge, materialBytesPerEntry = limit)

    private fun view(vararg files: Pair<String, ByteArray>) = CoverageTestSupport.apk(files.associate { (p, b) -> p to b.copyOf() })

    private fun signals(bundle: ByteArray, limit: Long = 128L shl 20): List<CoverageSignal> {
        val results = context(limit).run(HermesAnalyzer(), view(BUNDLE to bundle))
        assertTrue(results.all { it.findings.isEmpty() && it.diagnostics.isEmpty() })
        return results.flatMap { it.coverageSignals }
    }

    private fun codes(bundle: ByteArray): List<String> {
        val found = signals(bundle)
        for (s in found) {
            assertEquals(listOf(BUNDLE), s.entries)
            assertEquals(if (s.code == "HERMES-HASH-MISMATCH") null else CoverageLevel.REDUCED, s.affects, s.code)
        }
        return found.map { it.code }.sorted()
    }

    /** [bytes] with the right hash at the end, so that only the fault of a test is reported. */
    private fun hashed(bytes: ByteArray): ByteArray = bytes.copyOf().also {
        MessageDigest.getInstance("SHA-1").apply { update(it, 0, it.size - 20) }.digest().copyInto(it, it.size - 20)
    }

    private fun image(vararg functions: Fn, version: Int = 96): ByteArray =
        hashed(HbcImage(version).also { it.functions = functions.toList() }.build())

    private fun fixtures(): List<Pair<String, ByteArray>> {
        val folder = Path.of(javaClass.getResource("/hbc/bin")!!.toURI())
        val files = Files.walk(folder).use { w -> w.asSequence().filter { Files.isRegularFile(it) }.sorted().toList() }
        return files.map { f ->
            val bytes = if (f.name.endsWith(".gz")) GZIPInputStream(Files.newInputStream(f)).use { it.readBytes() } else f.readBytes()
            "${f.parent.name}/${f.name}" to bytes
        }
    }

    private fun fixture(name: String) = fixtures().single { it.first == name }.second

    @Test
    fun `no committed test bundle gives a signal`() {
        val all = fixtures()
        assertTrue(all.size > 60)
        val said = all.mapNotNull { (name, bytes) -> signals(bytes).takeIf { it.isNotEmpty() }?.let { name to it.map { s -> s.detail } } }
        assertEquals(emptyList(), said)
    }

    @Test
    fun `a file that cannot be read says why`() {
        val good = fixture("96/crypto.hbc")
        assertEquals(listOf("HERMES-NOT-READ"), codes(good.copyOf(good.size / 2)))
        assertEquals(listOf("HERMES-NOT-READ"), codes(HbcImage.patch(good, 8, 97)))
        val delta = good.copyOf().also { for (i in 0 until 8) it[i] = (it[i].toInt() xor 0xff).toByte() }
        assertEquals(listOf("HERMES-NOT-READ"), codes(delta))
        val details = listOf(good.copyOf(good.size / 2), HbcImage.patch(good, 8, 97), delta).map { signals(it).single().detail }
        assertEquals(3, details.toSet().size, "$details")
    }

    @Test
    fun `a file over the limit is not read`() {
        val found = signals(fixture("96/crypto.hbc"), limit = 64).single()
        assertEquals("HERMES-NOT-READ", found.code)
        assertTrue("limit" in found.detail, found.detail)
    }

    @Test
    fun `an empty start function is partly read`() {
        assertEquals(listOf("HERMES-PARTLY-READ"), codes(image(Fn(size = 0), Fn(), Fn())))
    }

    @Test
    fun `more than half of the functions empty is partly read, half is not`() {
        val found = signals(image(Fn(), Fn(size = 0), Fn(size = 0), Fn(size = 0), Fn())).single()
        assertEquals("HERMES-PARTLY-READ", found.code)
        assertTrue("3 of 5" in found.detail, found.detail)
        assertEquals(emptyList(), codes(image(Fn(), Fn(size = 0), Fn(), Fn(size = 0))))
    }

    @Test
    fun `a function over its limit is partly read`() {
        val image = HbcImage(96).also {
            it.functions = listOf(Fn(), Fn(size = 1_000_001, large = true))
            it.capacity = 1 shl 21
        }
        val found = signals(hashed(image.build())).single()
        assertEquals("HERMES-PARTLY-READ", found.code)
        assertTrue("1 function(s)" in found.detail, found.detail)
    }

    @Test
    fun `a start function with unreadable code is partly read and has no modules`() {
        val bad = image(Fn(code = byteArrayOf(-1, -1, -1, -1)), Fn())
        assertEquals(listOf("HERMES-MODULES-UNKNOWN", "HERMES-PARTLY-READ"), codes(bad))
    }

    @Test
    fun `a wrong file hash is a note without a level`() {
        val bytes = fixture("99/crypto.hbc").copyOf()
        bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 1).toByte()
        assertEquals(listOf("HERMES-HASH-MISMATCH"), codes(bytes))
    }

    @Test
    fun `the candidates are the React Native code files with the magic`() {
        val good = fixture("96/crypto.hbc")
        val files = view(
            BUNDLE to good, "assets/renamed.bin" to good, "res/raw/other" to good, "lib/arm64-v8a/libx.so" to good,
            "assets/plain/index.android.bundle" to "var a = 1;".toByteArray(), "assets/data.bin" to ByteArray(64),
        )
        val units = HermesAnalyzer().units(files, context())
        assertEquals(listOf(BUNDLE, "assets/renamed.bin", "res/raw/other"), units.map { it.key })
        assertEquals(emptyList(), HermesAnalyzer().units(view("assets/data.bin" to ByteArray(64)), context()))
    }

    @Test
    fun `a named bundle that is not Hermes and not JavaScript gives a signal`() {
        val encrypted = byteArrayOf(0x9c.toByte(), 0x01, 0xff.toByte(), 0x80.toByte(), 0x33, 0x00, 0x7f, 0x12, 0x40, 0x05)
        val control = "ab\u0001defghij".toByteArray()
        for ((path, bytes) in listOf(BUNDLE to ByteArray(0), BUNDLE to encrypted, BUNDLE to control, "assets/app.hbc" to "var a = 1;".toByteArray(), "assets/app.hbc" to ByteArray(0))) {
            val found = context().run(HermesAnalyzer(), view(path to bytes)).flatMap { it.coverageSignals }
            assertEquals(listOf("HERMES-NOT-READ" to CoverageLevel.REDUCED), found.map { it.code to it.affects }, "$path ${bytes.size}")
            assertEquals(listOf(path), found.single().entries)
        }
        val run = CoverageTestSupport.run(view(BUNDLE to encrypted, "classes.dex" to ByteArray(1 shl 20)))
        assertEquals(CoverageLevel.REDUCED, run.coverage.level, "without the Hermes pass: any React Native code")
    }

    @Test
    fun `plain JavaScript and a RAM bundle give no signal`() {
        val bom = byteArrayOf(0xef.toByte(), 0xbb.toByte(), 0xbf.toByte())
        val plain = listOf(
            "var a = 1;".toByteArray(), bom + "var a=1;".toByteArray(), "\t\r\n\n__d(f);".toByteArray(),
            // The eighth byte is the first one of a character of three bytes.
            "// abcd\u20ac done".toByteArray(), bom + "//ab\u20ac".toByteArray(), "a".toByteArray(),
            byteArrayOf(0xe5.toByte(), 0xd1.toByte(), 0x0b, 0xfb.toByte(), 1, 0, 0, 0, 0, 0),
        )
        for (bytes in plain) assertEquals(emptyList(), HermesAnalyzer().units(view(BUNDLE to bytes), context()), bytes.decodeToString())
        // Another name is a candidate only with the magic.
        assertEquals(emptyList(), HermesAnalyzer().units(view("assets/other.bin" to ByteArray(0)), context()))
    }

    @Test
    fun `the text of a signal says why and what to do`() {
        val good = fixture("96/crypto.hbc")
        val version = signals(HbcImage.patch(good, 8, 97)).single().detail
        assertTrue("its bytecode version is 97; this tool reads 96, 98 and 99" in version, version)
        val cut = signals(good.copyOf(good.size / 2)).single().detail
        assertTrue(cut.startsWith("The code of a React Native bundle could not be checked: "), cut)
        val other = context().run(HermesAnalyzer(), view("assets/app.hbc" to "var a = 1;".toByteArray())).flatMap { it.coverageSignals }.single().detail
        assertTrue("could not be checked: it does not start like Hermes bytecode; it may be encrypted, damaged or another format." in other, other)
        assertTrue(cut.endsWith("Check the build. Of the calls in React Native code only those into crypto-js, node-forge and jsencrypt are analysed."), cut)
        val part = signals(image(Fn(size = 0), Fn())).single().detail
        assertTrue(part.startsWith("The code of a React Native bundle (Hermes) could be checked only in part: "), part)
        assertTrue(part.endsWith("Check the build. Of the calls in React Native code only those into crypto-js, node-forge and jsencrypt are analysed."), part)
        val modules = signals(image(Fn(code = byteArrayOf(-1, -1, -1, -1)), Fn())).single { it.code == "HERMES-MODULES-UNKNOWN" }.detail
        assertTrue(modules.startsWith("It is not known which library each part of a React Native bundle (Hermes) belongs to: "), modules)
    }

    @Test
    fun `kept bodies have a budget of their own, and the dataflow still runs once`() {
        val bytes = fixture("96/metro.hbc")
        val expected = ArrayList<List<Int>>()
        HbcDataflow(HbcFile.read(bytes)).read { expected += it.functions }
        val seen = ArrayList<List<Int>>()
        val modules = HbcModules.read(HbcFile.read(bytes), kept = 150, visitor = { seen += it.functions })
        assertEquals(HbcOriginReason.LIMIT, modules.error)
        assertEquals(expected, seen)
    }

    @Test
    fun `a small file cannot make the kept bodies grow without limit`() {
        // A smaller budget than the default, so that the test JVM can hold what is kept; HostileFixtures has the default.
        fun read(functions: Int): Pair<HbcOriginReason?, Long> =
            HbcModules.read(HbcFile.read(HbcBomb.keptArrays(functions)), kept = 20_000_000).let { it.error to it.keptCost }
        val (none, cost) = read(20)
        assertEquals(null, none)
        // 8 for each of the 65,535 elements of each array: they are all held.
        assertTrue(cost > 20 * 65_535 * 8L, "$cost")
        val (error, held) = read(60)
        assertEquals(HbcOriginReason.LIMIT, error)
        assertTrue(held <= 20_000_000, "$held")
    }

    @Test
    fun `every set member and path key of a kept value is charged`() {
        val path = HbcValue.Path(HbcValue.Global, listOf(HbcKey.Index(1), HbcKey.Index(2)))
        // 50 for each of the 2 members and of the 2 keys.
        val set = HbcValue.OneOf(setOf(HbcValue.Number(1.0), path))
        fun content() = HbcObject(mapOf(HbcKey.Index(0) to set), true, emptyList())
        assertEquals(150, HbcModules.cost(HbcBody(readable = true, given = listOf(HbcValue.Null))))
        assertEquals(350, HbcModules.cost(HbcBody(readable = true, given = listOf(set))))
        // Every place that keeps a value: 100 for the body, 7 things of 50 and 11 sets of 200.
        val body = HbcBody(
            readable = true,
            calls = listOf(HbcBody.Call(0, HbcCallKind.entries.first(), set, set)),
            slotWrites = listOf(HbcBody.SlotWrite(null, 0, set)),
            writes = listOf(HbcBody.Write(set, null, set, content = content())),
            given = listOf(set),
            defines = listOf(HbcBody.Define("__d", set, set, content())),
            returned = set,
        )
        assertEquals(100 + 7 * 50 + 11 * 200L, HbcModules.cost(body))
    }

    @Test
    fun `the compiled test bundles stay far below the budget for kept bodies`() {
        val most = fixtures().maxOf { (_, bytes) -> HbcModules.read(HbcFile.read(bytes)).keptCost }
        println("kept bodies: the largest of the test bundles costs $most of ${HbcModules.KEPT_BUDGET}")
        assertTrue(most > 0 && most * 10 < HbcModules.KEPT_BUDGET, "$most")
    }

    @Test
    fun `two bundles never fit into a heap of 2 GB`() {
        val units = HermesAnalyzer().units(view(BUNDLE to fixture("96/crypto.hbc")), context())
        // The memory semaphore reserves weight times 8 (defaults.yaml).
        assertTrue(2 * units.single().weightBytes * 8 > 2L shl 30)
        assertTrue(units.single().weightBytes * 8 <= 2L shl 30, "one bundle fits")
    }

    @Test
    fun `a damaged bundle beside a large DEX is not FULL, and says why`() {
        val good = fixture("96/crypto.hbc")
        val files = view(BUNDLE to good.copyOf(64), "classes.dex" to ByteArray(1 shl 20))
        val run = CoverageTestSupport.run(files)
        assertEquals(CoverageLevel.REDUCED, run.coverage.level, "without the Hermes pass: any React Native code")
        val signals = context().run(HermesAnalyzer(), files).flatMap { it.coverageSignals }
        val level = CoverageCalculator.compute(CoverageInput(run.evidence, signals, emptyList()), CoverageTestSupport.thresholds).level
        assertNotEquals(CoverageLevel.FULL, level)
    }

    @Test
    fun `the module reader hands on all facts and the disassembly`() {
        val bytes = fixture("96/metro.hbc")
        val expected = ArrayList<List<Int>>()
        HbcDataflow(HbcFile.read(bytes)).read { expected += it.functions }
        for (steps in longArrayOf(100_000_000, 1)) {
            val file = HbcFile.read(bytes)
            val seen = ArrayList<List<Int>>()
            val modules = HbcModules.read(file, steps = steps, visitor = { seen += it.functions })
            assertEquals(expected, seen, "steps $steps")
            assertEquals(file.functions.size, modules.disassembly.errors.size)
        }
    }

    private fun own(name: String): ByteArray = Path.of("src/test/resources/js-libraries/own/$name.hbc").readBytes()

    private fun notes(analyzer: HermesAnalyzer, bundle: ByteArray): List<String> =
        context().run(analyzer, view(BUNDLE to bundle)).flatMap { it.coverageSignals }.map {
            assertEquals("HERMES-NOT-FOLLOWED" to CoverageLevel.REDUCED, it.code to it.affects)
            it.detail
        }

    @Test
    fun `a library in a build that is not known is named in a note`() {
        for (version in listOf(96, 98, 99)) {
            val expected = "crypto-js is in this React Native bundle, but this build of it is not one CBOMatic knows, so its calls are not in this list. " +
                "Known: versions 3.3.0, 4.1.1, 4.2.0, built with the React Native 0.76.9 preset."
            assertEquals(listOf(expected), notes(HermesAnalyzer(), own("$version-attack-unknown-build")))
        }
    }

    @Test
    fun `a library whose calls were left out at the work limit is named in a note`() {
        for (version in listOf(96, 98, 99)) {
            val bytes = own("$version-library")
            val file = HbcFile.read(bytes)
            val known = listOf(HbcLibraryFile("crypto-js/core.js", emptyList(), false, emptyList(), mapOf(version to HbcModules.read(file).codePrint(0)!!)))
            val expected = "crypto-js is in this React Native bundle, but following its calls takes more work than the limit allows. Its calls are not in this list."
            assertEquals(listOf(expected), notes(HermesAnalyzer(known, 10), bytes))
        }
    }

    /** Outputs cut a detail after 512 characters; the file names come after the sentence (H08b). */
    @Test
    fun `the longest sentence about a bundle is not cut`() {
        val most = 9_999_999
        val parts = HermesAnalyzer.partlyReadParts(most, most, most, most, most, true, most)
        assertEquals(6, parts.size)
        val detail = HermesAnalyzer.partlyReadDetail(parts, check = true)
        assertTrue(detail.length <= 512, "${detail.length}: $detail")
    }

    private companion object {
        const val BUNDLE = "assets/index.android.bundle"
    }
}
