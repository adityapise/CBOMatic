package dev.cbomatic.analyzers.material

import dev.cbomatic.analyzers.library.TextXml
import dev.cbomatic.analyzers.manifest.ManifestAnalyzer
import dev.cbomatic.api.AnalysisContext
import dev.cbomatic.api.Analyzer
import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.FactKey
import dev.cbomatic.api.Platform
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.WorkUnit

/**
 * (cut item 4) String resources (§5.5 row "String resources"): the default-configuration `@string/…` values of every
 * `resources.arsc` / `resources.pb`, read through the manifest analyzer's resource tables, scanned like DEX strings
 * (base64/hex of at least 64 characters or PEM; SPKI, PKCS#8, PKCS#1 RSA key or certificate). MEDIUM. The cut removes
 * this analyzer and its service entry alone.
 */
public class StringResourceMaterialAnalyzer : Analyzer {
    override val id: String = ID
    override val version: Int = 1
    override val platforms: Set<Platform> = setOf(Platform.ANDROID)
    override val requires: Set<FactKey<*>> = setOf(ManifestAnalyzer.MANIFESTS)
    override val produces: Set<FactKey<*>> = emptySet()

    override fun accepts(a: ArtifactView): Boolean = a.kind.isAndroidApp || a.kind.isLibrary

    override fun units(a: ArtifactView, ctx: AnalysisContext): List<WorkUnit> {
        if (a.kind.isLibrary) {
            val values = a.entries().filter { it.container.isEmpty() && VALUES.matches(it.path) }
            return if (values.isEmpty()) emptyList() else listOf(WorkUnit(id, UNIT, values, values.sumOf { it.size }))
        }
        val tables = a.entries().filter { it.path == ManifestAnalyzer.tablePath(it.container) }
        return if (tables.isEmpty()) emptyList() else listOf(WorkUnit(id, UNIT, tables, tables.sumOf { it.size }))
    }

    override fun analyze(unit: WorkUnit, a: ArtifactView, ctx: AnalysisContext): AnalyzerResult {
        if (a.kind.isLibrary) return textValues(unit, a, ctx)
        val manifests = ctx.fact(ManifestAnalyzer.MANIFESTS) ?: return AnalyzerResult(emptyList(), emptyList(), emptyList())
        val findings = mutableListOf<RawFinding>()
        val diagnostics = mutableListOf<AnalyzerDiagnostic>()
        for (facts in manifests.byContainer.values.sortedBy { it.container }) {
            val table = facts.resources ?: continue
            val shown = EntryRef(facts.container, ManifestAnalyzer.tablePath(facts.container), 0, 0, 0, 0).display
            val scanner = MaterialScanner(ctx, MaterialAnalyzer.ID, shown, shown)
            table.strings().filter { it.second.length >= MaterialScanner.MIN_ENCODED_CHARS }.sortedBy { it.first }.forEach { (name, value) ->
                scanner.scanText(value, Origin("@string/$name", null, Confidence.MEDIUM, null), MaterialScanner.CODE_SHAPES)
            }
            findings += scanner.findings
            diagnostics += scanner.problems.distinct().sorted().map { AnalyzerDiagnostic(MaterialAnalyzer.ID, it, DiagnosticStatus.SKIPPED, listOf(shown)) }
        }
        return AnalyzerResult(findings, emptyList(), diagnostics)
    }

    /** An AAR holds its resource values as text XML; only the default configuration (`res/values/`) is read. */
    private fun textValues(unit: WorkUnit, a: ArtifactView, ctx: AnalysisContext): AnalyzerResult {
        val findings = mutableListOf<RawFinding>()
        val diagnostics = mutableListOf<AnalyzerDiagnostic>()
        val unread = mutableListOf<String>()
        for (e in unit.entries) {
            val shown = e.display
            val strings = sortedMapOf<String, String>()
            val bytes = if (e.size > ctx.budgets.materialBytesPerEntry) null else a.bytes(e, ctx.budgets.materialBytesPerEntry)
            val ok = bytes != null && TextXml.read(bytes) { r ->
                if (r.localName == "string") {
                    val name = TextXml.attribute(r, "name")
                    val value = TextXml.text(r)
                    if (name != null && value.length >= MaterialScanner.MIN_ENCODED_CHARS) strings[name] = value
                }
            }
            if (!ok) {
                diagnostics += AnalyzerDiagnostic(MaterialAnalyzer.ID, UNREADABLE_VALUES, DiagnosticStatus.FAILED, listOf(shown))
                unread += shown
            }
            val scanner = MaterialScanner(ctx, MaterialAnalyzer.ID, shown, shown)
            strings.forEach { (name, value) -> scanner.scanText(value, Origin("@string/$name", null, Confidence.MEDIUM, null), MaterialScanner.CODE_SHAPES) }
            findings += scanner.findings
            diagnostics += scanner.problems.distinct().sorted().map { AnalyzerDiagnostic(MaterialAnalyzer.ID, it, DiagnosticStatus.SKIPPED, listOf(shown)) }
        }
        val names = unread.sorted().distinct()
        val signals = if (names.isEmpty()) {
            emptyList()
        } else {
            val text = "${names.size} resource file(s) of the library could not be read for keys, for example ${names.first()}"
            listOf(CoverageSignal(UNREADABLE_VALUES, text, CoverageLevel.REDUCED, names.take(MAX_NAMES)))
        }
        return AnalyzerResult(findings, signals, diagnostics)
    }

    public companion object {
        public const val ID: String = "material-strings"
        private const val UNIT = "string-resources"
        private const val MAX_NAMES = 10
        private const val UNREADABLE_VALUES = "LIB-VALUES-UNREADABLE"
        private val VALUES = Regex("^res/values/[^/]+\\.xml$")
    }
}
