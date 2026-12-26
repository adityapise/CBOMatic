package dev.cbomatic.analyzers.coverage

import dev.cbomatic.analyzers.coverage.CoverageTestSupport.apk
import dev.cbomatic.analyzers.coverage.CoverageTestSupport.ascii
import dev.cbomatic.analyzers.coverage.CoverageTestSupport.run
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageNotes
import dev.cbomatic.api.Framework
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
            assertTrue(w.startsWith("CBM-W003 - ") && ": ${f.display} app: ${f.notAnalysed} is not analysed by CBOMatic v0.1." in w, w)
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
