package dev.cbomatic.engine.coverage

import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.Coverage
import dev.cbomatic.api.CoverageEvidence
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageNotes
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.CoverageThresholds
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.Framework
import dev.cbomatic.api.ModelOrder
import dev.cbomatic.api.ObfuscationEvidence

/** Everything the level depends on; no archive needed (P15: the level is a pure function of signals). */
public data class CoverageInput(
    /** From the coverage analyzer; null when it did not run (then no share is computed). */
    val evidence: CoverageEvidence?,
    /** Signals of ingest and every analyzer (`SPLITS-MISSING`, `SINGLE-SPLIT`, `LIMIT-HIT`, `ANOMALOUS-INPUT`, …). */
    val signals: List<CoverageSignal>,
    val diagnostics: List<AnalyzerDiagnostic>,
    /** Findings dropped above the A.5 cap. */
    val findingsDropped: Long = 0,
    /** The scan stopped before any unit ran. */
    val scanAborted: Boolean = false,
    /** `--force-anomalous` was needed: the level is at most REDUCED (§4.6, A.15). */
    val anomalousInput: Boolean = false,
)

/**
 * The coverage level of A.15: every signal code with the level it forces, then every MINIMAL condition before every
 * REDUCED condition; FULL when none holds. Pure: same input, same [Coverage].
 */
public object CoverageCalculator {
    public const val CODE_SHARE: String = "CODE-SHARE"
    public const val NO_CODE: String = "NO-CODE"
    public const val NO_CODE_FOUND: String = CoverageNotes.NO_CODE_FOUND
    public const val MANIFEST_CLASSES_MISSING: String = "MANIFEST-CLASSES-MISSING"
    public const val PROTECTOR_NAMED: String = CoverageNotes.PROTECTOR_NAMED
    public const val PROTECTOR_GENERIC: String = "PROTECTOR-GENERIC"
    public const val HIGH_ENTROPY_ASSET: String = "HIGH-ENTROPY-ASSET"
    public const val ENCRYPTED_CODE: String = "ENCRYPTED-CODE-SUSPECTED"
    public const val DYNAMIC_LOAD: String = "DYNAMIC-LOAD"
    public const val OBF_STRINGS: String = "OBF-STRINGS"
    public const val OBF_DECRYPTOR: String = "OBF-DECRYPTOR"
    public const val OBF_REFLECTION: String = "OBF-REFLECTION"
    public const val ANALYZER_FAILURE: String = "ANALYZER-FAILURE"
    public const val ANOMALOUS_INPUT: String = "ANOMALOUS-INPUT"
    public const val SCAN_ABORTED: String = "SCAN-ABORTED"
    public const val FINDINGS_CAPPED: String = "FINDINGS-CAPPED"

    private const val PERCENT = 100L
    private const val PER_THOUSAND = 1000L
    private const val GENERIC_MIN_SIGNALS = 2

    /** Display limit for the class names in the note form of `MANIFEST-CLASSES-MISSING` (text only, no level effect). */
    private const val MAX_NAMED_CLASSES = 10

    private val FAILED = setOf(
        DiagnosticStatus.FAILED, DiagnosticStatus.BUDGET_EXCEEDED, DiagnosticStatus.TIMED_OUT, DiagnosticStatus.OOM, DiagnosticStatus.CRASHED,
    )

    public fun compute(input: CoverageInput, t: CoverageThresholds): Coverage {
        val out = input.signals.toMutableList()
        var analysed = 0L
        var total = 0L
        val notAnalysed = sortedSetOf(CoverageNotes.CONSTANT_TRACKING, CoverageNotes.NOT_COVERED, CoverageNotes.OTHER_NATIVE)
        input.evidence?.let { e ->
            val r = evidence(e, t, input.signals.any { it.code == DYNAMIC_LOAD })
            out += r.signals
            analysed = r.analysed
            total = r.total
            notAnalysed += r.notAnalysed
        }
        val failed = input.diagnostics.filter { it.status in FAILED }
        if (failed.isNotEmpty()) {
            out += CoverageSignal(ANALYZER_FAILURE, "${failed.size} analyzer unit(s) failed or hit a budget", CoverageLevel.REDUCED,
                failed.flatMap { it.affectedFiles }.sorted().distinct())
        }
        if (input.findingsDropped > 0) {
            out += CoverageSignal(FINDINGS_CAPPED, "${input.findingsDropped} findings dropped above the findings cap", CoverageLevel.REDUCED, emptyList())
        }
        if (input.scanAborted && out.none { it.code == SCAN_ABORTED }) {
            out += CoverageSignal(SCAN_ABORTED, "scan stopped before any unit ran", CoverageLevel.MINIMAL, emptyList())
        }
        if (input.anomalousInput && out.none { it.code == ANOMALOUS_INPUT }) {
            out += CoverageSignal(ANOMALOUS_INPUT, "--force-anomalous: Android would refuse this archive", CoverageLevel.REDUCED, emptyList())
        }
        val signals = merge(out)
        return Coverage(level(signals, input.anomalousInput), analysed, total, signals, notAnalysed.toList())
    }

    /** MINIMAL conditions first, then REDUCED; `--force-anomalous` keeps the level below FULL. */
    public fun level(signals: List<CoverageSignal>, anomalousInput: Boolean = false): CoverageLevel {
        val level = when {
            signals.any { it.affects == CoverageLevel.MINIMAL } -> CoverageLevel.MINIMAL
            signals.any { it.affects == CoverageLevel.REDUCED } -> CoverageLevel.REDUCED
            else -> CoverageLevel.FULL
        }
        return if (anomalousInput && level == CoverageLevel.FULL) CoverageLevel.REDUCED else level
    }

    private class EvidenceResult(val signals: List<CoverageSignal>, val analysed: Long, val total: Long, val notAnalysed: List<String>)

    /** [offChainDex]: another analyzer reported `DYNAMIC-LOAD` (DEX outside the ART chain). */
    private fun evidence(e: CoverageEvidence, t: CoverageThresholds, offChainDex: Boolean): EvidenceResult {
        val s = mutableListOf<CoverageSignal>()
        val notAnalysed = mutableListOf<String>()
        val missing = e.manifestClassesMissing.isNotEmpty()
        val loader = e.dexLoaderEntries.isNotEmpty()
        val named = e.protectorNames.isNotEmpty()
        val obf = e.obfuscation?.let { obfuscation(it, t) }.orEmpty()
        val decryptor = obf.any { it.code == OBF_DECRYPTOR }
        if (missing) s += manifestClassesMissing(e, named || decryptor || loader || offChainDex)
        if (loader) s += CoverageSignal(DYNAMIC_LOAD, "DexClassLoader / InMemoryDexClassLoader call sites", CoverageLevel.REDUCED, e.dexLoaderEntries)
        e.highEntropyAssets.forEach { a ->
            s += CoverageSignal(HIGH_ENTROPY_ASSET, "high-entropy asset with no known file magic (note only)", null, listOf(a.entry))
        }
        val encrypted = e.highEntropyAssets.isNotEmpty() && (named || loader || missing)
        if (encrypted) {
            s += CoverageSignal(ENCRYPTED_CODE, "high-entropy assets with a protector or dynamic-loading signal: counted as code, not analysed", null,
                e.highEntropyAssets.map { it.entry })
            notAnalysed += CoverageNotes.ENCRYPTED_CODE
        }
        s += obf
        val generic = listOf(missing, e.highEntropyAssets.isNotEmpty() && loader, decryptor).count { it } >= GENERIC_MIN_SIGNALS
        val protectorLevel = if (e.calledNonLibrary < t.protectorMinCalled) CoverageLevel.MINIMAL else CoverageLevel.REDUCED
        val calledNote = "${e.calledNonLibrary} CALLED occurrence(s) in non-library DEX"
        e.protectorNames.forEach { n -> s += CoverageSignal(PROTECTOR_NAMED + n, "protector named by a knowledge rule; $calledNote", protectorLevel, emptyList()) }
        if (generic) s += CoverageSignal(PROTECTOR_GENERIC, "generic protector signals; $calledNote", protectorLevel, emptyList())

        val dexTotal = (e.dexAnalysed + e.dexNotAnalysed).sumOf { it.bytes }
        val analysed = e.dexAnalysed.sumOf { it.bytes }
        val byFramework = e.runtimeCode.filter { it.framework != null }.groupBy { it.framework }
        for (f in Framework.entries) {
            val code = byFramework[f].orEmpty()
            if (f !in e.frameworks && code.isEmpty()) continue
            val bytes = code.sumOf { it.bytes }
            val detail = buildString {
                append("${f.display}: ${f.notAnalysed} is not analysed ($bytes code bytes, DEX $dexTotal)")
                if (f == Framework.FLUTTER) append("; ${CoverageNotes.FLUTTER_PLUGIN_DEX}")
            }
            // A.15: MINIMAL if its code bytes exceed the DEX code bytes; otherwise the code share decides.
            s += CoverageSignal(f.signal, detail, if (bytes > dexTotal) CoverageLevel.MINIMAL else null, code.map { it.entry }.sorted().distinct())
            notAnalysed += CoverageNotes.frameworkNotAnalysed(f)
        }
        val total = dexTotal + e.runtimeCode.sumOf { it.bytes } + if (encrypted) e.highEntropyAssets.sumOf { it.bytes } else 0
        s += share(e, analysed, total, t)
        return EvidenceResult(s, analysed, total, notAnalysed)
    }

    /**
     * A.15 `MANIFEST-CLASSES-MISSING` (changed 23 Dec 2026): MINIMAL when the `Application` class or a launcher activity
     * is missing, or another protector signal ([protector]: named protector, `OBF-DECRYPTOR`, `DYNAMIC-LOAD`) is present;
     * otherwise a note that names the classes (leftover components of unpacked apps, e.g. K-9 Mail).
     */
    private fun manifestClassesMissing(e: CoverageEvidence, protector: Boolean): CoverageSignal {
        val n = e.manifestClassesMissing.size
        if (e.manifestEntryPointsMissing.isNotEmpty() || protector) {
            return CoverageSignal(MANIFEST_CLASSES_MISSING, "$n manifest class(es) not defined in any loaded DEX: code loaded at runtime / packed",
                CoverageLevel.MINIMAL, e.manifestEntries)
        }
        val shown = e.manifestClassesMissing.take(MAX_NAMED_CLASSES).joinToString(", ")
        val more = if (n > MAX_NAMED_CLASSES) " and ${n - MAX_NAMED_CLASSES} more" else ""
        return CoverageSignal(MANIFEST_CLASSES_MISSING,
            "$n manifest component class(es) not defined in any loaded DEX, not an entry point and no other protector signal (note only): $shown$more",
            null, e.manifestEntries)
    }

    private fun share(e: CoverageEvidence, analysed: Long, total: Long, t: CoverageThresholds): CoverageSignal {
        if (total == 0L) {
            return if (!e.hasCode || e.manifestCodeClasses == 0) {
                CoverageSignal(NO_CODE, "no code entries and no manifest class that needs code: share 100.00", null, emptyList())
            } else {
                CoverageSignal(NO_CODE_FOUND, "manifest classes need code but no code entry was found", CoverageLevel.MINIMAL, emptyList())
            }
        }
        val bp = CoverageNotes.basisPoints(analysed, total)
        val level = when {
            bp < t.codeShareMinimalBelowBp -> CoverageLevel.MINIMAL
            bp < t.codeShareReducedBelowBp -> CoverageLevel.REDUCED
            else -> null
        }
        return CoverageSignal(CODE_SHARE, "${CoverageNotes.share(bp)}% of code bytes analysed ($analysed of $total)", level, emptyList())
    }

    /** Cut item 13: the three A.15 obfuscation indicators; integer arithmetic on the counts. */
    public fun obfuscation(o: ObfuscationEvidence, t: CoverageThresholds): List<CoverageSignal> = buildList {
        if (o.stringsCounted > 0 && o.stringsHighEntropy * PERCENT > o.stringsCounted * t.obfStringSharePercent.toLong()) {
            add(CoverageSignal(OBF_STRINGS, "${o.stringsHighEntropy} of ${o.stringsCounted} long strings are high-entropy", CoverageLevel.REDUCED, emptyList()))
        }
        if (o.decryptorMaxSites >= t.obfDecryptorMinSites && o.decryptorMaxSites * PERCENT >= o.constStringMethods * t.obfDecryptorSharePercent.toLong()) {
            add(CoverageSignal(OBF_DECRYPTOR, "one static string decryptor with ${o.decryptorMaxSites} call sites", CoverageLevel.REDUCED, emptyList()))
        }
        if (o.methods > 0 && o.reflectionSites * PER_THOUSAND >= o.methods * t.obfReflectionPerThousandMethods.toLong()) {
            add(CoverageSignal(OBF_REFLECTION, "${o.reflectionSites} reflection call sites in ${o.methods} methods", CoverageLevel.REDUCED, emptyList()))
        }
    }

    /** One signal per (code, detail): entries joined, the strongest level kept; sorted as [ModelOrder.signal]. */
    private fun merge(signals: List<CoverageSignal>): List<CoverageSignal> =
        signals.groupBy { it.code to it.detail }.values.map { same ->
            val first = same.first()
            CoverageSignal(first.code, first.detail, same.mapNotNull { it.affects }.maxByOrNull { it.ordinal }, same.flatMap { it.entries }.sorted().distinct())
        }.sortedWith(ModelOrder.signal)
}
