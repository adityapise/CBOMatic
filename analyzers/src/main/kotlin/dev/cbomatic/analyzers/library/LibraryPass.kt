package dev.cbomatic.analyzers.library

import dev.cbomatic.analyzers.dex.DexAnalyzer
import dev.cbomatic.analyzers.dex.LibraryDetector
import dev.cbomatic.analyzers.jvm.ClassFailure
import dev.cbomatic.analyzers.jvm.ClassFile
import dev.cbomatic.analyzers.jvm.ConvertedJar
import dev.cbomatic.analyzers.jvm.D8Warning
import dev.cbomatic.analyzers.jvm.JvmDex
import dev.cbomatic.analyzers.jvm.JvmToDex
import dev.cbomatic.api.AnalysisContext
import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.LibraryFound
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.WorkUnit
import java.io.IOException

/**
 * The class files of an AAR or JAR (DESIGN Appendix D): read, converted to DEX in memory with D8, then the same DEX pass
 * as an app. Every class that does not get through is a FAILED diagnostic and a coverage signal, so a loss is never silent.
 */
internal class LibraryPass(private val analyzer: DexAnalyzer, private val ctx: AnalysisContext) {
    private val findings = mutableListOf<RawFinding>()
    private val signals = mutableListOf<CoverageSignal>()
    private val diagnostics = mutableListOf<AnalyzerDiagnostic>()

    /** The input's name, shown for a plain JAR's own classes. */
    private var inputName = ""

    /** The main jar has a crypto `Provider` class, or is a known library that offers algorithms. */
    private var provider = false

    private var mainJar = ""

    private fun shownJar(container: String): String = container.ifEmpty { inputName }

    fun run(unit: WorkUnit, a: ArtifactView): AnalyzerResult {
        inputName = a.fileName
        mainJar = LibraryCode.mainJar(a)
        provider = LibraryCode.ownLibraries(LibraryCode.mainClasses(a), ctx.knowledge).any { it.provides.isNotEmpty() }
        val t = ctx.thresholds.library
        val classes = mutableListOf<ClassFile>()
        val unreadable = mutableListOf<String>()
        val tooLarge = mutableListOf<String>()
        val bytesOfJar = HashMap<String, Long>()
        for (e in unit.entries) {
            val used = bytesOfJar[e.container] ?: 0
            if (e.size > t.classBytesPerJar - used || e.size > ctx.limits.maxEntryBytes) {
                tooLarge += e.display
                continue
            }
            bytesOfJar[e.container] = used + e.size
            try {
                classes += ClassFile(e.container, e.path, a.bytes(e, ctx.limits.maxEntryBytes))
            } catch (_: IOException) {
                unreadable += e.display // wrong checksum, damaged data or an inflation limit
            }
        }
        lost(CLASS_TOO_LARGE, tooLarge)
        lost(CLASS_UNREADABLE, unreadable)

        val dex = JvmToDex(t.minApi, t.retries, t.runs, t.inputFactor).convert(classes)
        val places = dex.classes.mapValues { (_, ref) -> if (ref.container.isEmpty()) ref.name else "${ref.container}!/${ref.name}" }
        val jars = dex.jars.map { jar(it, places) }
        failures(dex)
        warnings(dex.warnings)
        if (provider) signals += CoverageSignal(CRYPTO_PROVIDER, CRYPTO_PROVIDER_TEXT, CoverageLevel.REDUCED, emptyList())
        ctx.publish(LibraryFacts.KEY, LibraryFacts(jars, places))
        return AnalyzerResult(findings, signals.sortedWith(compareBy<CoverageSignal> { it.code }.thenBy { it.detail }), diagnostics.sortedBy { it.code })
    }

    private fun jar(jar: ConvertedJar, places: Map<String, String>): LibraryJar {
        val shown = shownJar(jar.container)
        var analysed = jar.analysedBytes
        // A problem means that only a part was converted; that part is always analysed.
        jar.problem?.let {
            diagnostics += AnalyzerDiagnostic(analyzer.id, it, DiagnosticStatus.FAILED, listOf(shown))
            signals += CoverageSignal(it, "$shown was converted only in part", CoverageLevel.REDUCED, listOf(shown))
        }
        for (file in jar.dex) {
            if (file.bytes.size > ctx.limits.maxDexBytes) {
                diagnostics += AnalyzerDiagnostic(analyzer.id, DexAnalyzer.LIMIT_DEX, DiagnosticStatus.BUDGET_EXCEEDED, listOf(shown))
                signals += CoverageSignal(DexAnalyzer.LIMIT_HIT, DexAnalyzer.LIMIT_DEX, CoverageLevel.REDUCED, listOf(shown))
                analysed = 0
                continue
            }
            val pass = analyzer.dex(file.bytes, shown, false, ctx, soleDex = false)
            signals += pass.result.coverageSignals
            val facts = pass.facts
            if (facts == null) {
                // D8 made something this reader cannot read: nothing of the jar counts as analysed.
                analysed = 0
                diagnostics += AnalyzerDiagnostic(analyzer.id, OUTPUT_UNREADABLE, DiagnosticStatus.FAILED, listOf(shown))
                continue
            }
            diagnostics += pass.result.diagnostics
            if (jar.container == mainJar) {
                provider = provider || pass.result.findings.any { f ->
                    f is LibraryFound && f.markers.any { it.startsWith("${LibraryDetector.STRUCTURAL}:") }
                }
            }
            findings += pass.result.findings.map { LibraryCode.relocate(it, places) }
            ctx.publish(
                DexAnalyzer.DEX_FACTS,
                facts.copy(
                    tlsConfigs = facts.tlsConfigs.map { LibraryCode.relocate(it, places) as dev.cbomatic.api.ProtocolConfigFound },
                    tlsCode = facts.tlsCode.map { it.copy(finding = LibraryCode.relocate(it.finding, places) as dev.cbomatic.api.CodeFinding) },
                ),
            )
        }
        return LibraryJar(jar.container, analysed)
    }

    private fun failures(dex: JvmDex) {
        dex.failed.groupBy { it.reason }.toSortedMap().forEach { (reason, list) ->
            lost(code(reason), list.map { if (it.ref.container.isEmpty()) it.ref.name else "${it.ref.container}!/${it.ref.name}" })
        }
    }

    /** One loss: a FAILED diagnostic with the first names, and a REDUCED signal that says how many. */
    private fun lost(code: String, names: List<String>) {
        if (names.isEmpty()) return
        val sorted = names.sorted().distinct()
        val first = sorted.take(MAX_NAMES)
        val more = if (sorted.size > first.size) " and ${sorted.size - first.size} more" else ""
        diagnostics += AnalyzerDiagnostic(analyzer.id, code, DiagnosticStatus.FAILED, first)
        signals += CoverageSignal(code, "${sorted.size} class file(s) not analysed: ${first.joinToString(", ")}$more", CoverageLevel.REDUCED, first)
    }

    /** D8's warnings quote the input, so control characters go here and the outputs sanitise the rest. */
    private fun warnings(all: List<D8Warning>) {
        if (all.isEmpty()) return
        val w = all.first()
        val text = "${shownJar(w.container)} ${w.name.orEmpty()}: ${w.message}".map { if (it.isISOControl()) ' ' else it }.joinToString("")
        signals += CoverageSignal(WARNINGS, "${all.size} D8 warning(s), the first: ${text.take(MAX_WARNING_TEXT)}", null, emptyList())
    }

    private fun code(reason: ClassFailure): String = when (reason) {
        ClassFailure.NOT_A_CLASS -> "D8-NOT-A-CLASS"
        ClassFailure.NAME_MISMATCH -> "D8-NAME-MISMATCH"
        ClassFailure.DUPLICATE -> "D8-DUPLICATE-CLASS"
        ClassFailure.TOO_NEW -> "D8-TOO-NEW"
        ClassFailure.REJECTED -> "D8-REJECTED"
        ClassFailure.JAR_NOT_ANALYSED -> "D8-NOT-CONVERTED"
    }

    private companion object {
        const val MAX_NAMES = 10
        const val CRYPTO_PROVIDER = "LIB-CRYPTO-PROVIDER"
        const val CRYPTO_PROVIDER_TEXT = "This library implements cryptography itself. Only crypto calls found in its code are listed, " +
            "not the algorithms it offers."
        const val MAX_WARNING_TEXT = 300
        const val CLASS_TOO_LARGE = "D8-CLASS-BYTE-CAP"
        const val CLASS_UNREADABLE = "D8-CLASS-UNREADABLE"
        const val OUTPUT_UNREADABLE = "D8-OUTPUT-UNREADABLE"
        const val WARNINGS = "D8-WARNINGS"
    }
}
