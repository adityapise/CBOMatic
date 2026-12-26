package dev.cbomatic.analyzers.coverage

import dev.cbomatic.analyzers.coverage.CoverageTestSupport.activity
import dev.cbomatic.analyzers.coverage.CoverageTestSupport.apk
import dev.cbomatic.analyzers.coverage.CoverageTestSupport.facts
import dev.cbomatic.analyzers.coverage.CoverageTestSupport.manifests
import dev.cbomatic.analyzers.coverage.CoverageTestSupport.model
import dev.cbomatic.analyzers.coverage.CoverageTestSupport.run
import dev.cbomatic.analyzers.manifest.ComponentKind
import dev.cbomatic.analyzers.manifest.ManifestComponent
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.InputKind
import dev.cbomatic.engine.coverage.CoverageCalculator
import dev.cbomatic.fixtures.android.MapArtifactView
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** §5.7 manifest ↔ DEX, A.15 `MANIFEST-CLASSES-MISSING` (MINIMAL), and the `NO-CODE` / `NO-CODE-FOUND` cases. */
class ManifestDexCheckTest {
    private val view = apk(mapOf("classes.dex" to ByteArray(1000), "classes2.dex" to ByteArray(500)))
    private val app = model(
        app = "com.example.app.App",
        components = listOf(
            activity("com.example.app.Main"),
            ManifestComponent(ComponentKind.SERVICE, "com.example.app.Sync", true),
            ManifestComponent(ComponentKind.RECEIVER, "com.example.app.Boot", true),
            ManifestComponent(ComponentKind.PROVIDER, "com.example.app.Files", true),
        ),
    )

    @Test
    fun `every manifest class defined in the chain - no signal, FULL`() {
        val r = run(view, manifests("" to app), listOf(facts("classes.dex", setOf("com.example.app.App", "com.example.app.Main")),
            facts("classes2.dex", setOf("com.example.app.Sync", "com.example.app.Boot", "com.example.app.Files"))))
        assertEquals(5, r.evidence.manifestCodeClasses)
        assertEquals(emptyList(), r.evidence.manifestClassesMissing)
        assertEquals(CoverageLevel.FULL, r.coverage.level)
    }

    @Test
    fun `a packed app - Application and activity not in any DEX - MINIMAL`() {
        val r = run(view, manifests("" to app), listOf(facts("classes.dex", setOf("com.stub.Loader")), facts("classes2.dex", setOf("com.example.app.Sync", "com.example.app.Boot", "com.example.app.Files"))))
        assertEquals(listOf("com.example.app.App", "com.example.app.Main"), r.evidence.manifestClassesMissing)
        val s = r.coverage.signals.single { it.code == CoverageCalculator.MANIFEST_CLASSES_MISSING }
        assertEquals(CoverageLevel.MINIMAL to listOf("AndroidManifest.xml"), s.affects to s.entries)
        assertTrue("code loaded at runtime / packed" in s.detail)
        assertEquals(CoverageLevel.MINIMAL, r.coverage.level)
    }

    @Test
    fun `a missing launcher activity alone is an entry point - MINIMAL`() {
        val m = model(components = listOf(activity("com.example.app.Main"), activity("com.example.app.Other")), launchers = listOf("com.example.app.Main"))
        val r = run(view, manifests("" to m), listOf(facts("classes.dex", setOf("com.example.app.Other")), facts("classes2.dex", emptySet())))
        assertEquals(listOf("com.example.app.Main"), r.evidence.manifestEntryPointsMissing)
        assertEquals(CoverageLevel.MINIMAL, r.coverage.level)
    }

    /** A.15 as changed 23 Dec 2026: K-9 Mail's leftover preview activity. */
    @Test
    fun `a leftover non-launcher component - a note naming the class, level unchanged`() {
        val m = model(app = "com.example.app.App", components = listOf(activity("com.example.app.Main"), activity("com.example.app.PreviewActivity")),
            launchers = listOf("com.example.app.Main"))
        val r = run(view, manifests("" to m), listOf(facts("classes.dex", setOf("com.example.app.App", "com.example.app.Main")), facts("classes2.dex", emptySet())))
        assertEquals(listOf("com.example.app.PreviewActivity"), r.evidence.manifestClassesMissing)
        assertEquals(emptyList(), r.evidence.manifestEntryPointsMissing)
        val s = r.coverage.signals.single { it.code == CoverageCalculator.MANIFEST_CLASSES_MISSING }
        assertEquals(null, s.affects)
        assertTrue("com.example.app.PreviewActivity" in s.detail, s.detail)
        assertEquals(CoverageLevel.FULL, r.coverage.level)
    }

    @Test
    fun `disabled components and activity aliases need no class`() {
        val m = model(components = listOf(activity("com.example.app.Main"), activity("com.example.app.Old", enabled = false),
            ManifestComponent(ComponentKind.ACTIVITY_ALIAS, "com.example.app.Launcher", true)))
        val r = run(view, manifests("" to m), listOf(facts("classes.dex", setOf("com.example.app.Main")), facts("classes2.dex", emptySet())))
        assertEquals(1, r.evidence.manifestCodeClasses)
        assertEquals(emptyList(), r.evidence.manifestClassesMissing)
    }

    @Test
    fun `a class defined only in off-chain DEX counts as missing`() {
        val v = apk(mapOf("classes.dex" to ByteArray(1000), "assets/real.dex" to ByteArray(900)))
        val r = run(v, manifests("" to model(app = "com.example.app.App")), listOf(facts("classes.dex", setOf("com.stub.A")), facts("assets/real.dex", setOf("com.example.app.App"), offChain = true)))
        assertEquals(listOf("com.example.app.App"), r.evidence.manifestClassesMissing)
    }

    @Test
    fun `a chain DEX file that was not read - the check does not run (its failure is its own signal)`() {
        val r = run(view, manifests("" to app), listOf(facts("classes.dex", setOf("com.stub.Loader"))))
        assertEquals(emptyList(), r.evidence.manifestClassesMissing)
        assertEquals(listOf("classes2.dex"), r.evidence.dexNotAnalysed.map { it.entry })
    }

    @Test
    fun `feature module classes count - the union of every chain DEX file and every manifest`() {
        val aab = MapArtifactView(InputKind.AAB, mapOf("" to emptyMap(), "base/" to mapOf("dex/classes.dex" to ByteArray(100)), "pay/" to mapOf("dex/classes.dex" to ByteArray(50))))
        val r = run(
            aab,
            manifests("base/" to model(app = "com.example.app.App"), "pay/" to model(components = listOf(activity("com.example.pay.PayActivity")))),
            listOf(facts("base/dex/classes.dex", setOf("com.example.app.App")), facts("pay/dex/classes.dex", setOf("com.example.pay.PayActivity"))),
        )
        assertEquals(2 to emptyList<String>(), r.evidence.manifestCodeClasses to r.evidence.manifestClassesMissing)
    }

    @Test
    fun `no code at all - NO-CODE with hasCode false or no class to run, NO-CODE-FOUND otherwise`() {
        val empty = apk(mapOf("res/raw/x" to ByteArray(10)))
        val noCode = run(empty, manifests("" to model(hasCode = false)), emptyList())
        assertEquals(CoverageLevel.FULL, noCode.coverage.level)
        assertTrue(noCode.coverage.signals.any { it.code == CoverageCalculator.NO_CODE })
        val noClasses = run(empty, manifests("" to model()), emptyList())
        assertTrue(noClasses.coverage.signals.any { it.code == CoverageCalculator.NO_CODE })
        val missing = run(empty, manifests("" to model(app = "com.example.app.App")), emptyList())
        assertEquals(CoverageLevel.MINIMAL, missing.coverage.level)
        assertTrue(missing.coverage.signals.any { it.code == CoverageCalculator.NO_CODE_FOUND })
    }

    @Test
    fun `platform Application class named in the manifest is not missing code - Flutter template`() {
        val flutter = model(app = "android.app.Application", components = listOf(activity("com.example.app.Main")))
        val r = run(view, manifests("" to flutter), listOf(facts("classes.dex", setOf("com.example.app.Main")), facts("classes2.dex", emptySet())))
        assertEquals(1, r.evidence.manifestCodeClasses)
        assertEquals(emptyList(), r.evidence.manifestClassesMissing)
        assertTrue(ManifestDexCheck.isPlatformClass("android.app.Application"))
        assertTrue(!ManifestDexCheck.isPlatformClass("androidx.startup.InitializationProvider"))
    }
}
