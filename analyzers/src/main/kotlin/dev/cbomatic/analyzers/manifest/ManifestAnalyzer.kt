package dev.cbomatic.analyzers.manifest

import dev.cbomatic.analyzers.dex.DexAnalyzer
import dev.cbomatic.api.AnalysisContext
import dev.cbomatic.api.Analyzer
import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.BudgetKind
import dev.cbomatic.api.CodeMeanings
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.FactKey
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.Platform
import dev.cbomatic.api.ProductFacts
import dev.cbomatic.api.WorkUnit
import java.io.IOException

/** The manifest of one container (APK `""`, a split, an AAB module) with its resource table and hash (§6.3). */
public class ManifestFacts(
    public val container: String,
    public val manifestEntry: String,
    public val model: ManifestData,
    public val resources: ResourceTable?,
    public val canonicalHash: String,
)

/** All manifests of the input; [base] is the app's own (P05 decision 6). */
public class ManifestSet(public val byContainer: Map<String, ManifestFacts>, public val base: String?) {
    public val baseFacts: ManifestFacts? get() = base?.let { byContainer[it] }
}

/**
 * Manifest analyzer (§3.3 item 6): one unit for every manifest of the input (manifests are small); a container
 * whose files hit a limit or are malformed gets its own diagnostic, the others are still read.
 */
public class ManifestAnalyzer : Analyzer {
    override val id: String = "manifest"
    override val version: Int = 1
    override val platforms: Set<Platform> = setOf(Platform.ANDROID)
    override val requires: Set<FactKey<*>> = emptySet()
    override val produces: Set<FactKey<*>> = setOf(MANIFESTS)

    override fun accepts(a: ArtifactView): Boolean = a.kind.isAndroidApp && manifests(a).isNotEmpty()

    override fun units(a: ArtifactView, ctx: AnalysisContext): List<WorkUnit> {
        val entries = a.entries().filter { e -> e.path == manifestPath(e.container) || e.path == tablePath(e.container) }
        return if (entries.isEmpty()) emptyList() else listOf(WorkUnit(id, "manifests", entries, entries.sumOf { it.size }))
    }

    override fun analyze(unit: WorkUnit, a: ArtifactView, ctx: AnalysisContext): AnalyzerResult {
        val byPath = a.entries().associateBy { it.container to it.path }
        val loaded = sortedMapOf<String, ManifestFacts>()
        val diagnostics = mutableListOf<AnalyzerDiagnostic>()
        val signals = mutableListOf<CoverageSignal>()
        for (m in manifests(a)) {
            val c = m.container
            val read = { path: String -> byPath[c to path]?.let { a.bytes(it, ctx.limits.maxEntryBytes) } }
            try {
                val l = if (c.endsWith("/")) {
                    AabFrontEnd(read, ctx.limits.maxPbMessages) { n -> ctx.checkpoint(BudgetKind.PB_MESSAGES, n) }.load()
                } else {
                    ApkFrontEnd(read, ctx.limits).load()
                }
                loaded[c] = ManifestFacts(c, m.display, l.model, l.resources, CanonicalManifestHash.of(l.model))
                l.tableFailure?.let { refused(c, it, diagnostics, signals) }
            } catch (e: ParseLimitException) {
                refused(c, e, diagnostics, signals)
            } catch (e: MalformedResourceException) {
                refused(c, e, diagnostics, signals)
            } catch (e: IOException) {
                diagnostics += AnalyzerDiagnostic(id, MALFORMED, DiagnosticStatus.FAILED, listOf(m.display))
            } catch (e: RuntimeException) {
                // ARSCLib throws unchecked exceptions on bad input.
                diagnostics += AnalyzerDiagnostic(id, MALFORMED, DiagnosticStatus.FAILED, listOf(m.display))
            }
        }
        val base = baseContainer(a.kind, loaded)
        ctx.publish(MANIFESTS, ManifestSet(loaded, base))
        val facts = base?.let { loaded[it] }
        val warnings = mutableListOf<String>()
        var product: ProductFacts? = null
        if (facts != null) {
            val model = facts.model
            val single = a.kind == InputKind.APK && (model.split != null || model.needsSplits)
            product = ProductFacts(model.packageName.ifEmpty { null }, model.label, model.versionName, model.versionCode,
                model.minSdk, model.targetSdk, model.debuggable, model.split != null || model.needsSplits, appPackages(model))
            if (model.debuggable) {
                warnings += W001
                signals += CoverageSignal(DexAnalyzer.UNSHRUNK, DexAnalyzer.UNSHRUNK_NOTE, null, listOf(facts.manifestEntry))
            }
            if (single) {
                val detail = singleSplitDetail(model.split)
                warnings += if (model.split == null) W004 else CodeMeanings.line(W004_CODE, detail)
                signals += CoverageSignal(SPLIT_ONLY, detail, CoverageLevel.MINIMAL, listOf(facts.manifestEntry))
            }
        }
        return AnalyzerResult(emptyList(), signals.sortedBy { it.code + it.detail }, diagnostics.sortedBy { it.affectedFiles.first() }, product, warnings)
    }

    /** The diagnostic (and, for a limit, the coverage signal) of a file a front end refused. */
    private fun refused(container: String, e: RuntimeException, diagnostics: MutableList<AnalyzerDiagnostic>, signals: MutableList<CoverageSignal>) {
        if (e is ParseLimitException) {
            val shown = display(container, e.entry)
            diagnostics += AnalyzerDiagnostic(id, e.code, DiagnosticStatus.BUDGET_EXCEEDED, listOf(shown))
            signals += CoverageSignal(LIMIT_HIT, e.code, CoverageLevel.REDUCED, listOf(shown))
        } else if (e is MalformedResourceException) {
            diagnostics += AnalyzerDiagnostic(id, MALFORMED, DiagnosticStatus.FAILED, listOf(display(container, e.entry)))
        }
    }

    private fun manifests(a: ArtifactView): List<EntryRef> = a.entries().filter { it.path == manifestPath(it.container) }

    private fun display(container: String, path: String): String = EntryRef(container, path, 0, 0, 0, 0).display

    public companion object {
        private const val DEBUG_SUFFIX = ".debug"

        /**
         * §5.8 `APP` packages: manifest package (also without `.debug`), `Application` and launcher-activity packages.
         * When the application id has a flavour suffix (`com.kunzisoft.keepass.libre`) and an `Application` or launcher
         * class lies under the id without its last part (`com.kunzisoft.keepass.app.App`), that parent is an app package
         * too, if it keeps at least [MIN_PARENT_SEGMENTS] parts (TRI01-7).
         */
        public fun appPackages(model: ManifestModel): List<String> = buildList {
            val pkg = model.packageName
            if (pkg.isNotEmpty()) add(pkg)
            if (pkg.endsWith(DEBUG_SUFFIX)) add(pkg.removeSuffix(DEBUG_SUFFIX))
            val classPackages = (listOfNotNull(model.applicationClass) + model.launcherActivities).filter { '.' in it }.map { it.substringBeforeLast('.') }
            addAll(classPackages)
            val parent = pkg.substringBeforeLast('.', "")
            if (parent.count { it == '.' } + 1 >= MIN_PARENT_SEGMENTS && classPackages.any { it.startsWith("$parent.") && !it.startsWith("$pkg.") && it != pkg }) add(parent)
        }.sorted().distinct()

        private const val MIN_PARENT_SEGMENTS = 3

        public val MANIFESTS: FactKey<ManifestSet> = FactKey("android.manifests", ManifestSet::class)
        public const val LIMIT_HIT: String = "LIMIT-HIT"
        public const val MALFORMED: String = "MANIFEST-MALFORMED"
        /** A.15 `SINGLE-SPLIT` (MINIMAL). */
        public const val SPLIT_ONLY: String = "SINGLE-SPLIT"
        public val W001: String = CodeMeanings.line("CBM-W001")
        private const val W004_CODE = "CBM-W004"
        public val W004: String = CodeMeanings.line(W004_CODE)
        public const val BASE_WITHOUT_SPLITS: String = "base split without its splits"

        /**
         * `SINGLE-SPLIT` detail (§4.6): a base APK that needs its splits, or a split APK scanned alone. A split named
         * `config.*` (or `<feature>.config.*`) is a configuration split; any other named split is a feature split.
         */
        public fun singleSplitDetail(split: String?): String = when {
            split == null -> BASE_WITHOUT_SPLITS
            split.startsWith("config.") || ".config." in split -> "configuration split ($split) scanned without its base APK"
            else -> "feature split ($split) scanned without its base APK"
        }

        public fun manifestPath(container: String): String = if (container.endsWith("/")) "manifest/AndroidManifest.xml" else "AndroidManifest.xml"

        public fun tablePath(container: String): String = if (container.endsWith("/")) "resources.pb" else "resources.arsc"

        /**
         * AAB `base/`; `.apks` and installed split sets the first APK without a `split` name (base-master, base.apk);
         * APK `""` (P05 decision 6).
         */
        public fun baseContainer(kind: InputKind, loaded: Map<String, ManifestFacts>): String? = when {
            kind == InputKind.AAB -> "base/".takeIf { it in loaded }
            kind.hasApkContainers -> loaded.values.filter { it.container.isNotEmpty() && it.model.split == null }.minByOrNull { it.container }?.container
                ?: loaded.keys.firstOrNull { it.isNotEmpty() }
            else -> "".takeIf { it in loaded }
        }
    }
}
