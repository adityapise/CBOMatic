package dev.cbomatic.analyzers.coverage

import dev.cbomatic.analyzers.coverage.CoverageTestSupport.apk
import dev.cbomatic.analyzers.coverage.CoverageTestSupport.facts
import dev.cbomatic.analyzers.coverage.CoverageTestSupport.manifests
import dev.cbomatic.analyzers.coverage.CoverageTestSupport.model
import dev.cbomatic.analyzers.coverage.CoverageTestSupport.run
import dev.cbomatic.api.CodeEntry
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageNotes
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.Framework
import dev.cbomatic.api.InputKind
import dev.cbomatic.engine.coverage.CoverageCalculator
import dev.cbomatic.fixtures.android.MapArtifactView
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** §5.7 / A.15 code-bytes share: what counts, what is analysed, per-ABI copies once, other `.so` excluded. */
class CodeBytesShareTest {
    @Test
    fun `DEX only - everything analysed, FULL`() {
        val r = run(apk(mapOf("classes.dex" to ByteArray(4000), "classes2.dex" to ByteArray(1000))), dex = listOf(facts("classes.dex"), facts("classes2.dex")))
        assertEquals(5000L to 5000L, r.coverage.codeBytesAnalysed to r.coverage.codeBytesTotal)
        assertEquals(CoverageLevel.FULL, r.coverage.level)
        assertEquals("100.00% of code bytes analysed (5000 of 5000)", r.coverage.signals.single { it.code == CoverageCalculator.CODE_SHARE }.detail)
    }

    @Test
    fun `Flutter with libapp_so in 3 ABIs across config splits - counted once, the largest, MINIMAL with the cross-platform message`() {
        val view = MapArtifactView(
            InputKind.APKS,
            mapOf(
                "" to emptyMap(),
                "splits/base-master.apk" to mapOf("classes.dex" to ByteArray(1_000_000)),
                "splits/base-arm64_v8a.apk" to mapOf("lib/arm64-v8a/libapp.so" to ByteArray(3_000_000), "lib/arm64-v8a/libflutter.so" to ByteArray(9_000_000)),
                "splits/base-armeabi_v7a.apk" to mapOf("lib/armeabi-v7a/libapp.so" to ByteArray(2_500_000), "lib/armeabi-v7a/libflutter.so" to ByteArray(7_000_000)),
                "splits/base-x86_64.apk" to mapOf("lib/x86_64/libapp.so" to ByteArray(3_200_000), "lib/x86_64/libflutter.so" to ByteArray(9_500_000)),
            ),
        )
        val r = run(view, manifests = manifests("splits/base-master.apk" to model()), dex = listOf(facts("splits/base-master.apk!/classes.dex")))
        assertEquals(listOf(CodeEntry("splits/base-x86_64.apk!/lib/x86_64/libapp.so", 3_200_000, Framework.FLUTTER)), r.evidence.runtimeCode)
        assertEquals(listOf(Framework.FLUTTER), r.evidence.frameworks)
        // libflutter.so is an "other .so": excluded from both sides.
        assertEquals(1_000_000L to 4_200_000L, r.coverage.codeBytesAnalysed to r.coverage.codeBytesTotal)
        assertEquals(CoverageLevel.MINIMAL, r.coverage.level)
        val fw = r.coverage.signals.single { it.code == "FRAMEWORK-FLUTTER" }
        assertEquals(CoverageLevel.MINIMAL, fw.affects)
        assertTrue(CoverageNotes.FLUTTER_PLUGIN_DEX in fw.detail)
        assertTrue(": ${CoverageNotes.crossPlatform(Framework.FLUTTER)} " in CoverageNotes.w003(r.coverage).single())
        assertTrue("MINIMAL coverage; use `--fail-on-coverage none`" in CoverageNotes.w003(r.coverage).single())
    }

    @Test
    fun `other native libraries are excluded from both sides`() {
        val r = run(apk(mapOf("classes.dex" to ByteArray(1000), "lib/arm64-v8a/libcrypto.so" to ByteArray(50_000), "lib/arm64-v8a/libfoo.so" to ByteArray(80_000))))
        assertEquals(1000L to 1000L, r.coverage.codeBytesAnalysed to r.coverage.codeBytesTotal)
        assertEquals(CoverageLevel.FULL, r.coverage.level)
        assertTrue(CoverageNotes.OTHER_NATIVE in r.coverage.notAnalysed)
    }

    @Test
    fun `a JS bundle is code but not analysed - share is floored`() {
        val r = run(apk(mapOf("classes.dex" to ByteArray(1_000_000), "assets/index.android.bundle" to ByteArray(400_000))))
        assertEquals(1_000_000L to 1_400_000L, r.coverage.codeBytesAnalysed to r.coverage.codeBytesTotal)
        assertEquals(7142L, CoverageNotes.basisPoints(r.coverage))
        assertEquals(CoverageLevel.REDUCED, r.coverage.level)
        assertEquals(CoverageLevel.REDUCED, r.coverage.signals.single { it.code == "FRAMEWORK-RN" }.affects, "never FULL, also with RN code < DEX")
    }

    @Test
    fun `a chain DEX file without facts is code but not analysed - off-chain DEX is outside the share`() {
        val view = apk(mapOf("classes.dex" to ByteArray(3000), "classes2.dex" to ByteArray(1000), "assets/plugin.dex" to ByteArray(9000)))
        val r = run(view, dex = listOf(facts("classes.dex"), facts("assets/plugin.dex", offChain = true)))
        assertEquals(listOf("classes2.dex"), r.evidence.codeNotAnalysed.map { it.entry })
        assertEquals(3000L to 4000L, r.coverage.codeBytesAnalysed to r.coverage.codeBytesTotal)
        assertEquals(CoverageLevel.REDUCED, r.coverage.level)
    }

    @Test
    fun `AAB modules - DEX under dex folders counts, libapp in module lib folders once`() {
        val view = MapArtifactView(
            InputKind.AAB,
            mapOf(
                "" to emptyMap(),
                "base/" to mapOf("dex/classes.dex" to ByteArray(2000), "lib/arm64-v8a/libapp.so" to ByteArray(700), "lib/x86_64/libapp.so" to ByteArray(800)),
                "feature/" to mapOf("dex/classes.dex" to ByteArray(500)),
            ),
        )
        val r = run(view, manifests = manifests("base/" to model()), dex = listOf(facts("base/dex/classes.dex"), facts("feature/dex/classes.dex")))
        assertEquals(2500L to 3300L, r.coverage.codeBytesAnalysed to r.coverage.codeBytesTotal)
        assertEquals(listOf("base/lib/x86_64/libapp.so"), r.evidence.runtimeCode.map { it.entry })
    }

    @Test
    fun `per-ABI rule - same file name under lib abi folders and ABI tokens in store names`() {
        fun e(path: String, size: Long, container: String = "") = EntryRef(container, path, size, size, 0, 0)
        val once = FrameworkDetect.oncePerAbi(
            listOf(
                e("lib/arm64-v8a/libapp.so", 10), e("lib/x86/libapp.so", 12), e("lib/arm64-v8a/libassemblies.arm64-v8a.blob.so", 5),
                e("lib/x86_64/libassemblies.x86_64.blob.so", 6), e("assemblies/assemblies.arm64_v8a.blob", 3), e("assemblies/assemblies.x86.blob", 2),
                e("assemblies/assemblies.blob", 1), e("assets/index.android.bundle", 4, "a.apk"), e("assets/index.android.bundle", 4, "b.apk"),
            ),
        )
        assertEquals(
            listOf("a.apk!/assets/index.android.bundle", "assemblies/assemblies.arm64_v8a.blob", "assemblies/assemblies.blob", "b.apk!/assets/index.android.bundle",
                "lib/x86/libapp.so", "lib/x86_64/libassemblies.x86_64.blob.so"),
            once.map { it.display },
        )
    }
}
