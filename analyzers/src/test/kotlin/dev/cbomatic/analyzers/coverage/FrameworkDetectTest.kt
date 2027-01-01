package dev.cbomatic.analyzers.coverage

import dev.cbomatic.analyzers.coverage.CoverageTestSupport.apk
import dev.cbomatic.analyzers.coverage.CoverageTestSupport.ascii
import dev.cbomatic.analyzers.coverage.CoverageTestSupport.run
import dev.cbomatic.analyzers.dex.DexAnalyzer
import dev.cbomatic.analyzers.material.HermesFiles
import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageNotes
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.Framework
import dev.cbomatic.api.PathGlob
import dev.cbomatic.engine.coverage.CoverageCalculator
import dev.cbomatic.fixtures.android.FakeContext
import java.io.IOException
import java.io.InputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** §5.7 frameworks (A.16 `frameworks.yaml`, M0-11 F9 .NET layouts) and the cross-platform message in `CBM-W003`. */
class FrameworkDetectTest {
    private val dex = "classes.dex" to ByteArray(1000)

    private fun code(files: Map<String, ByteArray>) = run(apk(mapOf(dex) + files)).evidence

    /** An ELF-looking file with [magic] at [at], followed by a store version byte. */
    private fun store(size: Int, at: Int?, version: Int = 3): ByteArray {
        val b = ByteArray(size)
        ascii("\u007fELF").copyInto(b)
        if (at != null) {
            ascii("XABA").copyInto(b, at)
            b[at + 4] = version.toByte()
        }
        return b
    }

    @Test
    fun `the texts of each framework`() {
        val known = "calls into known builds of crypto-js, node-forge and jsencrypt"
        val exit5 = "Exit 5 (coverage too low) is the default for MINIMAL coverage; use `--fail-on-coverage none` in CI once you have read the coverage section."
        assertEquals(
            "React Native app: of the JavaScript code, only $known in Hermes bytecode are analysed. All other JavaScript is not analysed. " +
                "The CBOM lists what these calls, DEX, native strings, NSC, signing and files show. $exit5",
            CoverageNotes.crossPlatform(Framework.RN),
        )
        assertEquals(
            "React Native library: of the JavaScript code, only $known in Hermes bytecode are analysed. All other JavaScript is not analysed. " +
                "The CBOM lists what these calls, class files, native strings and files show. $exit5",
            CoverageNotes.crossPlatform(Framework.RN, library = true),
        )
        assertEquals(
            "Flutter app: Dart code is not analysed by CBOMatic. The CBOM lists what DEX, native strings, NSC, signing and files show. $exit5",
            CoverageNotes.crossPlatform(Framework.FLUTTER),
        )
        assertEquals(
            "JavaScript and Hermes code (React Native) is not analysed, except $known in Hermes bytecode; for the rest only its strings are scanned.",
            CoverageNotes.frameworkNotAnalysed(Framework.RN),
        )
        assertEquals("Dart code (Flutter) is not analysed; only its strings are scanned.", CoverageNotes.frameworkNotAnalysed(Framework.FLUTTER))
        assertTrue(CoverageNotes.NOT_COVERED.endsWith(", Dart code, and JavaScript call sites, except $known in Hermes bytecode (of the rest only strings are scanned)."))
    }

    @Test
    fun `Flutter - engine library alone marks the framework, libapp_so is its code`() {
        assertEquals(listOf(Framework.FLUTTER) to emptyList<String>(), code(mapOf("lib/arm64-v8a/libflutter.so" to ByteArray(50))).let { it.frameworks to it.runtimeCode.map { c -> c.entry } })
        val e = code(mapOf("lib/arm64-v8a/libflutter.so" to ByteArray(50), "lib/arm64-v8a/libapp.so" to ByteArray(5000)))
        assertEquals(listOf("lib/arm64-v8a/libapp.so"), e.runtimeCode.map { it.entry })
    }

    @Test
    fun `React Native - bundle anywhere and Hermes files under assets are code, libhermes is a marker`() {
        val e = code(mapOf("assets/index.android.bundle" to ByteArray(300), "assets/extra/chunk.hbc" to ByteArray(200), "lib/x86/libhermes.so" to ByteArray(10)))
        assertEquals(listOf(Framework.RN), e.frameworks)
        assertEquals(listOf("assets/extra/chunk.hbc", "assets/index.android.bundle"), e.runtimeCode.map { it.entry })
        assertEquals(listOf(Framework.RN), code(mapOf("lib/x86/libreactnativejni.so" to ByteArray(10))).frameworks)
    }

    private val magic = byteArrayOf(0xC6.toByte(), 0x1F, 0xBC.toByte(), 0x03, 0xC1.toByte(), 0x03, 0x19, 0x1F)
    private val deltaMagic = ByteArray(8) { (magic[it].toInt().inv()).toByte() }

    @Test
    fun `React Native - current library names are markers`() {
        for (lib in listOf("libhermesvm.so", "libreactnative.so")) {
            assertEquals(listOf(Framework.RN), code(mapOf("lib/arm64-v8a/$lib" to ByteArray(10))).frameworks, lib)
        }
    }

    @Test
    fun `a renamed Hermes bundle under assets or res raw is React Native code`() {
        for (version in HermesFiles.VERSIONS) {
            val bytes = HermesFiles.binary(version, "crypto")
            for (name in listOf("assets/main.jsa", "res/raw/app", "assets/a/b/c.bin")) {
                val e = code(mapOf(name to bytes))
                assertEquals(listOf(Framework.RN), e.frameworks, "$version $name")
                assertEquals(listOf(Triple(name, bytes.size.toLong(), Framework.RN)), e.runtimeCode.map { Triple(it.entry, it.bytes, it.framework) }, "$version $name")
            }
        }
        assertEquals(listOf("assets/x"), code(mapOf("assets/x" to deltaMagic)).runtimeCode.map { it.entry }, "delta form, magic and nothing else")
        // Capacitor's folder without its marker: the glob counts nothing there, so the magic decides.
        assertEquals(listOf("assets/public/a.js"), code(mapOf("assets/public/a.js" to magic)).runtimeCode.map { it.entry })
    }

    @Test
    fun `a counted bundle stays on the high-entropy list only if it looks encrypted, and is counted once`() {
        val size = 2 * CoverageTestSupport.MIB
        // Real Hermes code is about 6 bits per byte; the text filler keeps this one well under the limit.
        val plain = magic + ascii("function render ").let { word -> ByteArray(size) { word[it % word.size] } }
        val fake = CoverageTestSupport.random(size, head = magic)
        val run = run(apk(mapOf(dex, "assets/fake.bin" to fake, "assets/plain.bin" to plain)))
        assertEquals(listOf("assets/fake.bin", "assets/plain.bin"), run.evidence.runtimeCode.map { it.entry })
        assertEquals(listOf("assets/fake.bin"), run.evidence.highEntropyAssets.map { it.entry })
        assertEquals(1000L + fake.size + plain.size, run.coverage.codeBytesTotal)
    }

    @Test
    fun `a packer payload behind the Hermes magic keeps PROTECTOR-GENERIC and MINIMAL`() {
        val manifest = CoverageTestSupport.manifests("" to CoverageTestSupport.model(app = "com.example.app.Shell"))
        val payload = CoverageTestSupport.random(2 * CoverageTestSupport.MIB, head = magic)
        val run = run(
            apk(mapOf(dex, "assets/p.bin" to payload)), manifests = manifest,
            dex = listOf(CoverageTestSupport.facts("classes.dex", dexLoaders = 1, called = 0)),
        )
        assertEquals(CoverageLevel.MINIMAL, run.coverage.level)
        val codes = run.coverage.signals.map { it.code }
        assertTrue(CoverageCalculator.PROTECTOR_GENERIC in codes && CoverageCalculator.ENCRYPTED_CODE in codes, "$codes")
        assertEquals(1000L + payload.size, run.coverage.codeBytesTotal, "counted once")
    }

    @Test
    fun `entries that cannot be read are reported in one FAILED diagnostic, also ones no other analyzer reads`() {
        val names = (10 until 40).map { "assets/bad$it" }
        fun analyze(bad: List<String>): AnalyzerResult {
            val view = apk(mapOf(dex, "assets/good" to magic) + bad.associateWith { magic })
            val broken = object : ArtifactView by view {
                override fun open(e: EntryRef): InputStream = if (e.path in bad) throw IOException("corrupt") else view.open(e)
            }
            val ctx = FakeContext(knowledge = CoverageTestSupport.knowledge)
            ctx.publish(DexAnalyzer.DEX_FACTS, CoverageTestSupport.facts("classes.dex"))
            val a = CoverageAnalyzer()
            return a.analyze(a.units(broken, ctx).single(), broken, ctx)
        }
        val one = analyze(listOf("assets/x.sf"))
        assertEquals(listOf("assets/good"), one.coverageEvidence!!.runtimeCode.map { it.entry })
        assertEquals(
            listOf(AnalyzerDiagnostic(CoverageAnalyzer.ID, "COVERAGE-UNREAD", DiagnosticStatus.FAILED, listOf("assets/x.sf"))),
            one.diagnostics,
        )
        val all = analyze(names)
        val many = all.diagnostics.single()
        assertEquals("COVERAGE-UNREAD", many.code, "the same code for every app")
        assertEquals(names.take(10), many.affectedFiles)
        val signal = all.coverageSignals.single()
        assertEquals("COVERAGE-UNREAD", signal.code)
        assertEquals(CoverageLevel.REDUCED, signal.affects)
        assertTrue(signal.detail.startsWith("30 file(s) could not be read"), signal.detail)
        assertEquals(names.take(10), signal.entries)
        assertEquals(emptyList(), analyze(emptyList()).diagnostics)
    }

    @Test
    fun `an unreadable large asset does not lose the coverage measurement`() {
        val view = apk(mapOf(dex, "assets/big.bin" to CoverageTestSupport.random(2 * CoverageTestSupport.MIB)))
        val broken = object : ArtifactView by view {
            override fun open(e: EntryRef): InputStream = if (e.path == "assets/big.bin") throw IOException("corrupt") else view.open(e)
        }
        val ctx = FakeContext(knowledge = CoverageTestSupport.knowledge)
        ctx.publish(DexAnalyzer.DEX_FACTS, CoverageTestSupport.facts("classes.dex"))
        assertEquals(emptyList(), CoverageAnalyzer().measure(broken, ctx).highEntropyAssets)
    }

    @Test
    fun `no magic at offset 0, outside the two folders, or plain JS under another name - not counted`() {
        val bundle = HermesFiles.binary(HermesFiles.VERSIONS.first(), "crypto")
        val files = mapOf(
            "assets/short" to magic.copyOf(7), "assets/empty" to ByteArray(0), "assets/late" to byteArrayOf(0) + magic,
            "root.bin" to bundle, "res/drawable/x.png" to bundle, "assets/main.jsa" to ascii("var CryptoJS = require('crypto-js');"),
            "assets/names.txt" to ascii("libhermesvm.so libreactnative.so index.android.bundle"),
        )
        val e = code(files)
        assertEquals(emptyList(), e.frameworks)
        assertEquals(emptyList(), e.runtimeCode)
    }

    @Test
    fun `many small entries are all read`() {
        val many = (0 until 20_000).associate { "assets/m/$it" to magic }
        assertEquals(20_000, code(many).runtimeCode.size)
    }

    @Test
    fun `NET 8 - raw store counts only with the XABA magic at offset 0`() {
        val good = ascii("XABA") + ByteArray(2000)
        val e = code(mapOf("assemblies/assemblies.blob" to good, "assemblies/assemblies.arm64_v8a.blob" to ByteArray(3000)))
        assertEquals(listOf("assemblies/assemblies.blob"), e.runtimeCode.map { it.entry })
        assertEquals(listOf(Framework.DOTNET), e.frameworks)
    }

    @Test
    fun `NET 9 - ELF wrapper with the store at 0x4000, per-ABI copies once`() {
        val e = code(mapOf("lib/arm64-v8a/libassemblies.arm64-v8a.blob.so" to store(0x5000, 0x4000), "lib/x86_64/libassemblies.x86_64.blob.so" to store(0x6000, 0x4000)))
        assertEquals(listOf("lib/x86_64/libassemblies.x86_64.blob.so"), e.runtimeCode.map { it.entry })
        assertEquals(listOf<String>(), code(mapOf("lib/arm64-v8a/libassemblies.arm64-v8a.blob.so" to store(0x5000, null))).runtimeCode.map { it.entry })
    }

    @Test
    fun `NET 10 and 11 - libassembly-store at 0x4000 or found by the XABA scan fallback`() {
        assertEquals(1, code(mapOf("lib/arm64-v8a/libassembly-store.so" to store(0x5000, 0x4000))).runtimeCode.size)
        assertEquals(1, code(mapOf("lib/arm64-v8a/libassembly-store.so" to store(0x9000, 0x8124))).runtimeCode.size, "_assembly_store anywhere")
        assertEquals(0, code(mapOf("lib/arm64-v8a/libassembly-store.so" to store(0x9000, 0x8124, version = 0x40))).runtimeCode.size, "implausible version")
        assertEquals(0, code(mapOf("lib/arm64-v8a/libassembly-store.so" to store(0x9000, null))).runtimeCode.size)
    }

    @Test
    fun `NET discrete assemblies and classic Xamarin count by name, libmonodroid is a marker`() {
        val e = code(mapOf("lib/arm64-v8a/lib_App.dll.so" to ByteArray(700), "lib/arm64-v8a/lib-de_App.resources.dll.so" to ByteArray(70), "assemblies/Mono.Android.dll" to ByteArray(900)))
        assertEquals(listOf("assemblies/Mono.Android.dll", "lib/arm64-v8a/lib-de_App.resources.dll.so", "lib/arm64-v8a/lib_App.dll.so"), e.runtimeCode.map { it.entry })
        assertEquals(listOf(Framework.DOTNET), code(mapOf("lib/arm64-v8a/libmonodroid.so" to ByteArray(10))).frameworks)
    }

    @Test
    fun `Unity - libil2cpp is code, libunity a marker`() {
        val e = code(mapOf("lib/arm64-v8a/libil2cpp.so" to ByteArray(4000), "lib/arm64-v8a/libunity.so" to ByteArray(9000)))
        assertEquals(listOf(Framework.UNITY), e.frameworks)
        assertEquals(listOf("lib/arm64-v8a/libil2cpp.so"), e.runtimeCode.map { it.entry })
    }

    @Test
    fun `Cordova www JS counts, Capacitor public JS only next to capacitor config`() {
        val cordova = code(mapOf("assets/www/cordova.js" to ByteArray(100), "assets/www/js/app.js" to ByteArray(200)))
        assertEquals(listOf(Framework.CORDOVA), cordova.frameworks)
        assertEquals(listOf("assets/www/cordova.js", "assets/www/js/app.js"), cordova.runtimeCode.map { it.entry })
        assertEquals(emptyList(), code(mapOf("assets/public/main.js" to ByteArray(100))).runtimeCode)
        val cap = code(mapOf("assets/public/main.js" to ByteArray(100), "assets/capacitor.config.json" to ByteArray(10)))
        assertEquals(listOf(Framework.CORDOVA) to listOf("assets/public/main.js"), cap.frameworks to cap.runtimeCode.map { it.entry })
    }

    @Test
    fun `a lone JS file under www names no framework but stays code that is not analysed`() {
        val lone = code(mapOf("assets/www/app.js" to ByteArray(422)))
        assertEquals(emptyList(), lone.frameworks)
        assertEquals(listOf("assets/www/app.js" to null), lone.runtimeCode.map { it.entry to it.framework })
        // Size does not make it Cordova either; each real marker does.
        assertEquals(emptyList(), code(mapOf("assets/www/app.js" to ByteArray(50_000))).frameworks)
        for (marker in listOf("assets/www/cordova.js", "assets/www/cordova_plugins.js")) {
            assertEquals(listOf(Framework.CORDOVA), code(mapOf("assets/www/app.js" to ByteArray(422), marker to ByteArray(10))).frameworks, marker)
        }
    }

    @Test
    fun `Cordova and Capacitor classes in the DEX are markers without any marker file`() {
        fun withClass(name: String, file: String) =
            run(apk(mapOf(dex, file to ByteArray(422))), dex = listOf(CoverageTestSupport.facts("classes.dex", setOf(name)))).evidence.frameworks
        assertEquals(listOf(Framework.CORDOVA), withClass("org.apache.cordova.CordovaActivity", "assets/www/app.js"))
        assertEquals(listOf(Framework.CORDOVA), withClass("com.getcapacitor.BridgeActivity", "assets/public/main.js"))
        assertEquals(emptyList(), withClass("com.example.app.Main", "assets/www/app.js"))
        assertEquals(emptyList(), withClass("org.apache.cordovalike.Main", "assets/www/app.js"))
    }

    @Test
    fun `a plain app has no framework`() {
        val e = code(mapOf("lib/arm64-v8a/libsqlcipher.so" to ByteArray(100), "assets/fonts/a.ttf" to ByteArray(100)))
        assertEquals(emptyList(), e.frameworks)
        assertEquals(emptyList(), e.runtimeCode)
    }

    @Test
    fun `each framework app with more framework code than DEX - MINIMAL and its cross-platform message`() {
        val apps = mapOf(
            Framework.FLUTTER to mapOf("lib/arm64-v8a/libapp.so" to ByteArray(5000)),
            Framework.RN to mapOf("assets/index.android.bundle" to ByteArray(5000)),
            Framework.DOTNET to mapOf("assemblies/App.dll" to ByteArray(5000)),
            Framework.UNITY to mapOf("lib/arm64-v8a/libil2cpp.so" to ByteArray(5000)),
            Framework.CORDOVA to mapOf("assets/www/cordova.js" to ByteArray(5000)),
        )
        apps.forEach { (f, files) ->
            val c = run(apk(mapOf(dex) + files)).coverage
            assertEquals(CoverageLevel.MINIMAL, c.level, f.name)
            assertEquals(CoverageLevel.MINIMAL, c.signals.single { it.code == f.signal }.affects, f.name)
            val w = CoverageNotes.w003(c).single()
            assertTrue(w.startsWith("CBM-W003 - ") && ": " + CoverageNotes.crossPlatform(f) in w && "v0.1" !in w, w)
            assertTrue("use `--fail-on-coverage none` in CI once you have read the coverage section." in w, w)
            assertTrue(CoverageNotes.frameworkNotAnalysed(f) in c.notAnalysed, f.name)
        }
    }

    @Test
    fun `path globs - star stays in a folder, double star spans folders`() {
        assertTrue(PathGlob("lib/*/libapp.so").matches("lib/arm64-v8a/libapp.so"))
        assertFalse(PathGlob("lib/*/libapp.so").matches("lib/a/b/libapp.so"))
        assertTrue(PathGlob("**/index.android.bundle").matches("index.android.bundle"))
        assertTrue(PathGlob("**/index.android.bundle").matches("assets/x/index.android.bundle"))
        assertTrue(PathGlob("assets/www/**/*.js").matches("assets/www/a.js"))
        assertTrue(PathGlob("assets/www/**/*.js").matches("assets/www/js/lib/a.js"))
        assertFalse(PathGlob("assets/www/**/*.js").matches("assets/www/a.json"))
        assertTrue(PathGlob("assemblies/assemblies*.blob").matches("assemblies/assemblies.x86.blob"))
        assertFalse(PathGlob("lib/?/x.so").matches("lib/ab/x.so"))
        assertFalse(PathGlob("lib/*/libapp.so").matches("LIB/x/libapp.so"), "case-sensitive")
    }
}
