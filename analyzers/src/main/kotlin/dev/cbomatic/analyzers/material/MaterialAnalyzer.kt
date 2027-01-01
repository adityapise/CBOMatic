package dev.cbomatic.analyzers.material

import dev.cbomatic.analyzers.native.NativeAnalyzer
import dev.cbomatic.analyzers.pin.PinLookup
import dev.cbomatic.analyzers.signing.V1Signature
import dev.cbomatic.api.AnalysisContext
import dev.cbomatic.api.PublicKeyFound
import dev.cbomatic.api.PrivateKeyFound
import dev.cbomatic.api.CertificateFound
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.Analyzer
import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.FactKey
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.Platform
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.WorkUnit
import java.util.Locale

/**
 * Embedded crypto material in files (§5.5 Sources row "Files", §3.3 item 15 part 1): every file under `assets/`,
 * `res/raw/` and the archive root (Java resources included; AAB `root/`), in every container (`.apks` splits, AAB
 * modules). One unit per file. At most `material-bytes-per-entry` bytes are scanned (the rest: signal
 * `MATERIAL-TRUNCATED`, INFO). Limit hits and bad material are diagnostics with status SKIPPED and the relative entry
 * path; they do not change the coverage level, because these entries are not code (§4.7).
 */
public class MaterialAnalyzer : Analyzer {
    override val id: String = ID
    override val version: Int = 1
    override val platforms: Set<Platform> = setOf(Platform.ANDROID)
    override val requires: Set<FactKey<*>> = emptySet()
    override val produces: Set<FactKey<*>> = emptySet()

    override fun accepts(a: ArtifactView): Boolean = a.kind.isAndroidApp || a.kind.isLibrary

    override fun units(a: ArtifactView, ctx: AnalysisContext): List<WorkUnit> {
        val nested = a.containers.filter { it.isNotEmpty() && !it.endsWith("/") }.toSet()
        return a.entries().filter { e -> e.size > 0 && e.path !in nested.takeIf { e.container.isEmpty() }.orEmpty() && isMaterialFile(a.kind, e) }
            .map { WorkUnit(id, it.display, listOf(it), minOf(it.size, ctx.budgets.materialBytesPerEntry)) }
            .sortedBy { it.key }
    }

    override fun analyze(unit: WorkUnit, a: ArtifactView, ctx: AnalysisContext): AnalyzerResult {
        val e = unit.entries.single()
        val shown = e.display
        val budget = ctx.budgets.materialBytesPerEntry
        val truncated = e.size > budget
        val bytes = if (truncated) a.open(e).use { it.readNBytes(budget.toInt()) } else a.bytes(e, budget)
        val scanner = MaterialScanner(ctx, id, shown, e.path.substringAfterLast('/'))
        val extra = try {
            when {
                JsMaterial.isHbc(bytes) -> bundle(JsMaterial.scanHbc(bytes, scanner, shown, id), ctx, shown)
                JsMaterial.isJsPath(e.path) -> bundle(JsMaterial.scanJs(bytes, scanner, shown, id), ctx, shown)
                JsMaterial.isOtherJs(e.path) -> otherJs(bytes, scanner, ctx, e)
                else -> {
                    scanner.scan(bytes)
                    emptyList()
                }
            }
        } finally {
            // The file may hold private key bytes: drop the copy as soon as the scan is done.
            bytes.fill(0)
        }
        val diagnostics = scanner.problems.distinct().sorted().map { AnalyzerDiagnostic(id, it, DiagnosticStatus.SKIPPED, listOf(shown)) }
        val signals = if (truncated) listOf(CoverageSignal(NativeAnalyzer.MATERIAL_TRUNCATED, TRUNCATED_NOTE, null, listOf(shown))) else emptyList()
        return AnalyzerResult(scanner.findings + PinLookup.resolveAll(extra, ctx.asOf), signals, diagnostics)
    }

    /**
     * C19: JavaScript outside the known folders is scanned as the plain file it was, and for libraries, keys and pins as
     * a bundle.
     */
    private fun otherJs(bytes: ByteArray, plain: MaterialScanner, ctx: AnalysisContext, e: EntryRef): List<RawFinding> {
        plain.scan(bytes)
        val js = MaterialScanner(ctx, id, e.display, e.path.substringAfterLast('/'))
        val extra = bundle(JsMaterial.scanJs(bytes, js, e.display, id), ctx, e.display)
        plain.problems += js.problems
        return unlisted(js.findings, plain.findings) + extra
    }

    /**
     * What of [joined] (the scan of the joined and unescaped text) the plain scan did not list. The place in the file and
     * the confidence differ between the two readings, so they do not count; each listed finding covers one of the others,
     * so that no key is listed twice.
     */
    private fun unlisted(joined: List<RawFinding>, listed: List<RawFinding>): List<RawFinding> {
        val left = listed.mapTo(mutableListOf(), ::content)
        return joined.filter { !left.remove(content(it)) }
    }

    private fun content(f: RawFinding): Any = when (f) {
        is CertificateFound -> f.derBase64
        is PublicKeyFound -> f.spkiBase64
        is PrivateKeyFound -> listOf(f.keyType, f.size, f.derivedSpkiSha256, f.curve)
        is AlgorithmUse -> listOf(f.sinkApi, f.rawAlgorithm, f.params, f.flags)
        else -> f
    }

    /**
     * (E-2) A JS or Hermes bundle replaces the plain file scan (§5.5 JS row): material and pins come from the joined,
     * unescaped text or the byte views, then the library markers.
     */
    private fun bundle(s: JsMaterial.Scanned, ctx: AnalysisContext, shown: String): List<RawFinding> = s.pins + jsMarkers(s, ctx, shown)

    /** (cut item 8) JS library markers → CAPABILITY library components; the cut removes this function alone. */
    private fun jsMarkers(s: JsMaterial.Scanned, ctx: AnalysisContext, shown: String): List<RawFinding> =
        JsMaterial.markers(s, ctx.knowledge.jsMarkers, shown, id)

    public companion object {
        public const val ID: String = "material"
        public const val TRUNCATED_NOTE: String = "only the first material-bytes-per-entry bytes of the file were scanned for material"

        /** AAB module folders whose content is not plain files of the installed app (protobuf XML, code, manifest). */
        private val AAB_SKIP = listOf("dex/", "manifest/", "lib/", "res/")
        private val APK_SKIP = listOf("lib/", "res/")

        /**
         * Files the §5.5 "Files" row covers. Skipped: code and binary XML (DEX, manifest, resource tables), `lib/`
         * (ELF, P14b), non-raw `res/`, the v1 signature files (signing analyzer), AAB metadata and nested archives
         * (their own containers are scanned).
         */
        public fun isMaterialFile(kind: InputKind, e: EntryRef): Boolean {
            val p = e.path
            if (p.endsWith("/")) return false
            val name = p.substringAfterLast('/')
            val lower = name.lowercase(Locale.ROOT)
            // A library's class files are read as code; its native libraries are the native analyzer's.
            if (kind.isLibrary && (lower.endsWith(".class") || lower.endsWith(".so"))) return false
            if (lower.endsWith(".dex") || p == V1Signature.MANIFEST || V1Signature.isBlockFile(p) || lower.endsWith(".sf")) return false
            val aabModule = kind == InputKind.AAB && e.container.endsWith("/")
            return when {
                kind == InputKind.AAB && e.container.isEmpty() -> false // BundleConfig.pb, BUNDLE-METADATA/
                kind.hasApkContainers && e.container.isEmpty() -> false // toc.pb and the inner APKs (scanned as containers)
                aabModule && '/' !in p -> false // resources.pb, assets.pb, native.pb …
                aabModule -> p.startsWith("res/raw/") || AAB_SKIP.none { p.startsWith(it) }
                p == "AndroidManifest.xml" || p == "resources.arsc" -> false
                else -> p.startsWith("res/raw/") || isShortenedRes(p, lower) || APK_SKIP.none { p.startsWith(it) }
            }
        }

        /**
         * A file straight under `res/` that is not compiled XML: AGP resource shortening (R8 release builds) renames
         * `res/raw/pub.der` to `res/Eu.der`, so `res/raw/` alone misses it (zoo case 052, FIX04). Images in the same
         * folder are sniffed and give nothing.
         */
        private fun isShortenedRes(p: String, lowerName: String): Boolean =
            p.startsWith("res/") && p.indexOf('/', "res/".length) < 0 && !lowerName.endsWith(".xml")
    }
}
