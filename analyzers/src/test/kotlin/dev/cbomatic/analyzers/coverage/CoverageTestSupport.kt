package dev.cbomatic.analyzers.coverage

import dev.cbomatic.analyzers.dex.DexAnalyzer
import dev.cbomatic.analyzers.dex.DexFacts
import dev.cbomatic.analyzers.dex.StringStats
import dev.cbomatic.analyzers.manifest.ComponentKind
import dev.cbomatic.analyzers.manifest.ManifestAnalyzer
import dev.cbomatic.analyzers.manifest.ManifestComponent
import dev.cbomatic.analyzers.manifest.ManifestData
import dev.cbomatic.analyzers.manifest.ManifestFacts
import dev.cbomatic.analyzers.manifest.ManifestSet
import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.Limits
import dev.cbomatic.api.Coverage
import dev.cbomatic.api.CoverageEvidence
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.Knowledge
import dev.cbomatic.engine.coverage.CoverageCalculator
import dev.cbomatic.engine.coverage.CoverageInput
import dev.cbomatic.engine.knowledge.KnowledgeLoader
import dev.cbomatic.fixtures.android.FakeContext
import dev.cbomatic.fixtures.android.MapArtifactView
import java.util.Random

/** Builders for coverage tests: manifests, DEX facts, sized entries, and a run of the coverage analyzer + level. */
object CoverageTestSupport {
    val knowledge: Knowledge by lazy { KnowledgeLoader.bundled() }
    val thresholds = FakeContext.BUNDLED_THRESHOLDS.coverage

    const val KIB = 1024
    const val MIB = 1024 * 1024

    fun model(app: String? = null, components: List<ManifestComponent> = emptyList(), hasCode: Boolean = true, launchers: List<String> = emptyList()) = ManifestData(
        "com.example.app", 1, "1.0", 24, 34, false, null, hasCode, null, null, app, launchers, components, emptyList(), null, false,
    )

    fun activity(name: String, enabled: Boolean = true) = ManifestComponent(ComponentKind.ACTIVITY, name, enabled)

    /** Manifests by container; the first is the base. */
    fun manifests(vararg byContainer: Pair<String, ManifestData>): ManifestSet {
        val facts = byContainer.associate { (c, m) -> c to ManifestFacts(c, if (c.isEmpty()) "AndroidManifest.xml" else "$c!/AndroidManifest.xml", m, null, "00") }
        return ManifestSet(facts, byContainer.first().first)
    }

    fun facts(entry: String, classes: Set<String> = setOf("com.example.app.Main"), offChain: Boolean = false, called: Int = 10, dexLoaders: Int = 0) = DexFacts(
        entry, offChain, classes.toSortedSet(), emptyList(), emptySet(), false, 100, called, StringStats(0, 0), 0, 0, 10, false,
        dexLoaderCalls = dexLoaders,
    )

    /** [n] bytes after a [head] (magic), the rest seeded random: entropy close to 8 bits per byte. */
    fun random(n: Int, seed: Long = 7, head: ByteArray = ByteArray(0)): ByteArray {
        val b = ByteArray(n)
        Random(seed).nextBytes(b)
        head.copyInto(b)
        return b
    }

    fun ascii(s: String): ByteArray = s.toByteArray(Charsets.US_ASCII)

    fun apk(files: Map<String, ByteArray>) = MapArtifactView(InputKind.APK, mapOf("" to files))

    class Run(val evidence: CoverageEvidence, val coverage: Coverage)

    /**
     * Publishes [manifests] and [dex] as the earlier phases would, runs the coverage unit, then the engine's level function.
     * With [runDex] the real DEX analyzer runs first on the view's DEX files instead.
     */
    fun run(
        view: ArtifactView, manifests: ManifestSet? = manifests("" to model()), dex: List<DexFacts> = listOf(facts("classes.dex")),
        k: Knowledge = knowledge, runDex: Boolean = false, limits: Limits = FakeContext.DEFAULT_LIMITS,
    ): Run {
        val ctx = FakeContext(knowledge = k, limits = limits)
        manifests?.let { ctx.publish(ManifestAnalyzer.MANIFESTS, it) }
        if (runDex) ctx.run(DexAnalyzer(), view) else dex.forEach { ctx.publish(DexAnalyzer.DEX_FACTS, it) }
        val a = CoverageAnalyzer()
        val evidence = checkNotNull(a.analyze(a.units(view, ctx).single(), view, ctx).coverageEvidence)
        return Run(evidence, CoverageCalculator.compute(CoverageInput(evidence, emptyList(), emptyList()), thresholds))
    }
}
