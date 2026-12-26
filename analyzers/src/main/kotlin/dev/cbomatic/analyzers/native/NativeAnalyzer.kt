package dev.cbomatic.analyzers.native

import dev.cbomatic.analyzers.material.ElfMaterial
import dev.cbomatic.api.AnalysisContext
import dev.cbomatic.api.Analyzer
import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.CoverageLevel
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
 * Native libraries (§5.6): one work unit per `.so` entry in every container (`lib/<abi>/`, `assets/`, AAB modules,
 * `.apks` config splits). Each unit reads the ELF program headers, scans the read-only PT_LOAD strings for version
 * fingerprints (cut item 5) and PQC markers (CAPABILITY only), and publishes one [NativeLibFact].
 *
 * ABI merge: each copy of a library gives its own findings with its own `loc.file`, and the library path as the
 * component hint; the attributor groups them by library name and by file name, so the same library in several ABIs is
 * one component with one occurrence per ABI.
 */
public class NativeAnalyzer : Analyzer {
    override val id: String = ID
    override val version: Int = 1
    override val platforms: Set<Platform> = setOf(Platform.ANDROID)
    override val requires: Set<FactKey<*>> = emptySet()
    override val produces: Set<FactKey<*>> = setOf(NATIVE_LIBS)

    override fun accepts(a: ArtifactView): Boolean = a.kind in KINDS

    override fun units(a: ArtifactView, ctx: AnalysisContext): List<WorkUnit> =
        a.entries().filter { isNativeLib(it.path) }.map { WorkUnit(id, it.display, listOf(it), it.size) }.sortedBy { it.key }

    override fun analyze(unit: WorkUnit, a: ArtifactView, ctx: AnalysisContext): AnalyzerResult {
        val e = unit.entries.single()
        val shown = e.display
        val file = e.path.substringAfterLast('/')
        val pathAbi = pathAbi(e.path)
        fun fact(valid: Boolean, machine: Int?, roBytes: Long, hits: List<FingerprintHit> = emptyList()) =
            NativeLibFact(shown, file, pathAbi ?: machine?.let(::machineAbi), e.size, NativeLibFact.FRAMEWORK_LIBS[file], valid, roBytes, hits)

        if (e.size > ctx.limits.maxEntryBytes) {
            ctx.publish(NATIVE_LIBS, fact(false, null, 0))
            return AnalyzerResult(
                emptyList(),
                listOf(CoverageSignal(LIMIT_HIT, LIMIT_ENTRY, CoverageLevel.REDUCED, listOf(shown))),
                listOf(AnalyzerDiagnostic(id, LIMIT_ENTRY, DiagnosticStatus.BUDGET_EXCEEDED, listOf(shown))),
            )
        }
        val bytes = a.bytes(e, ctx.limits.maxEntryBytes)
        val image = try {
            ElfReader.read(bytes)
        } catch (ex: ElfMalformedException) {
            ctx.publish(NATIVE_LIBS, fact(false, null, 0))
            // A file named .so without the ELF magic is not a native library (packed payloads, data files): note only.
            if (ex.code == ElfReader.NOT_ELF) {
                ctx.log.record(ex.code, shown)
                return AnalyzerResult(emptyList(), emptyList(), emptyList())
            }
            return AnalyzerResult(emptyList(), emptyList(), listOf(AnalyzerDiagnostic(id, ex.code, DiagnosticStatus.FAILED, listOf(shown))))
        }
        image.problems.forEach { ctx.log.record(it, shown) }

        val budget = ctx.budgets.elfLoadBytesPerElf
        val fingerprints = NativeFingerprinter(ctx.knowledge.nativeFingerprints)
        val markers = PqcMarkerScanner(ctx.knowledge.nativeFingerprints.pqcMarkers)
        val stats = ElfStrings.scan(bytes, image, budget) { offset, text ->
            fingerprints.accept(offset, text)
            markers.accept(offset, text)
        }
        for (needle in markers.derNeedles) {
            ElfStrings.find(bytes, image, budget, needle).firstOrNull()?.let { markers.acceptDer(it, needle) }
        }
        val signals = if (stats.truncated) listOf(CoverageSignal(MATERIAL_TRUNCATED, ELF_TRUNCATED_NOTE, null, listOf(shown))) else emptyList()
        val libs = fingerprints.findings(shown, e.path)
        val material = elfMaterial(bytes, image, budget, ctx, shown, e.path)
        val findings: List<RawFinding> = libs + markers.draftFindings(shown, e.path) + markers.findings(shown, e.path) + material.first
        val hits = libs.map { FingerprintHit(it.name, it.version) }
        ctx.publish(NATIVE_LIBS, fact(true, image.machine, image.readOnlyRanges.sumOf { it.length }, hits))
        val diagnostics = material.second.distinct().sorted().map { AnalyzerDiagnostic(id, it, DiagnosticStatus.SKIPPED, listOf(shown)) }
        return AnalyzerResult(findings, signals, diagnostics)
    }

    /** (E-2) Material and pin strings in the read-only data (§5.5, P14b); emergency cut E removes this call alone. */
    private fun elfMaterial(bytes: ByteArray, image: ElfImage, budget: Long, ctx: AnalysisContext, shown: String, path: String): Pair<List<RawFinding>, List<String>> {
        val m = ElfMaterial(ctx, shown, path.substringAfterLast('/'), path)
        return m.scan(bytes, image, budget) to m.problems
    }

    public companion object {
        public const val ID: String = "native"
        public val NATIVE_LIBS: FactKey<NativeLibFact> = FactKey("nativeLibs", NativeLibFact::class)
        public const val LIMIT_HIT: String = "LIMIT-HIT"
        public const val LIMIT_ENTRY: String = "LIMIT-ENTRY"

        /** A.5: the ELF PT_LOAD byte budget truncates like the material budget (INFO, no level change). */
        public const val MATERIAL_TRUNCATED: String = "MATERIAL-TRUNCATED"
        public const val ELF_TRUNCATED_NOTE: String = "ELF read-only PT_LOAD bytes over elf-load-bytes-per-elf; rest not scanned"

        private val KINDS = setOf(InputKind.APK, InputKind.APKS, InputKind.AAB, InputKind.SPLIT_SET)
        private val ABIS = setOf("arm64-v8a", "armeabi-v7a", "armeabi", "x86", "x86_64", "riscv64", "mips", "mips64")

        /** Any entry whose file name ends in `.so` (case-insensitive). */
        public fun isNativeLib(path: String): Boolean = !path.endsWith("/") && path.substringAfterLast('/').lowercase(Locale.ROOT).endsWith(".so")

        /** The ABI of `lib/<abi>/…` (also inside AAB modules, whose container holds the module folder). */
        public fun pathAbi(path: String): String? {
            val parts = path.split('/')
            return if (parts.size >= 3 && parts[0] == "lib" && parts[1] in ABIS) parts[1] else null
        }

        /** Android ABI of an ELF `e_machine`. */
        public fun machineAbi(machine: Int): String? = when (machine) {
            EM_386 -> "x86"
            EM_ARM -> "armeabi-v7a"
            EM_X86_64 -> "x86_64"
            EM_AARCH64 -> "arm64-v8a"
            EM_RISCV -> "riscv64"
            else -> null
        }

        private const val EM_386 = 3
        private const val EM_ARM = 40
        private const val EM_X86_64 = 62
        private const val EM_AARCH64 = 183
        private const val EM_RISCV = 243
    }
}
