package dev.cbomatic.engine.coverage

import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.CodeLoader
import dev.cbomatic.api.CodeMeanings
import dev.cbomatic.api.Coverage
import dev.cbomatic.api.CoverageEvidence
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageNotes
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.CoverageThresholds
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.Framework
import dev.cbomatic.api.LoaderSite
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

    /** The note for loaders of known libraries: its own code, because Appendix T prints codes only. */
    public const val DYNAMIC_LOAD_LIBRARY: String = "DYNAMIC-LOAD-LIBRARY"
    public const val OBF_STRINGS: String = "OBF-STRINGS"
    public const val OBF_DECRYPTOR: String = "OBF-DECRYPTOR"
    public const val OBF_REFLECTION: String = "OBF-REFLECTION"
    public const val ANALYZER_FAILURE: String = "ANALYZER-FAILURE"
    public const val ANOMALOUS_INPUT: String = "ANOMALOUS-INPUT"
    public const val SCAN_ABORTED: String = "SCAN-ABORTED"
    public const val FINDINGS_CAPPED: String = "FINDINGS-CAPPED"

    private const val NO_BUNDLE = "no JavaScript bundle found; it may be renamed or downloaded"
    private const val PERCENT = 100L
    private const val PER_THOUSAND = 1000L
    private const val FULL_SHARE_BP = 10_000L
    private const val GENERIC_MIN_SIGNALS = 2

    /** Display limit for the names of missing classes and of DEX files with loader calls (text only, no level effect). */
    private const val MAX_NAMED = 10

    /** Shown characters of a DEX path, the outputs' length cap of a detail, and the room for " and N more". */
    private const val MAX_PATH_CHARS = 150
    private const val DETAIL_CHARS = 512
    private const val MORE_CHARS = 24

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
        out += notListed(input.diagnostics)
        if (input.findingsDropped > 0) {
            out += CoverageSignal(FINDINGS_CAPPED, "${input.findingsDropped} findings dropped above the findings cap", CoverageLevel.REDUCED, emptyList())
        }
        if (input.scanAborted && out.none { it.code == SCAN_ABORTED }) {
            out += CoverageSignal(SCAN_ABORTED, "scan stopped before any unit ran", CoverageLevel.MINIMAL, emptyList())
        }
        if (input.anomalousInput && out.none { it.code == ANOMALOUS_INPUT }) {
            out += CoverageSignal(ANOMALOUS_INPUT, "--force-anomalous: Android would refuse this archive", CoverageLevel.REDUCED, emptyList())
        }
        val signals = nameFiles(merge(out))
        return Coverage(level(signals, input.anomalousInput), analysed, total, signals, notAnalysed.toList())
    }

    /**
     * C14: keys or certificates skipped at a limit, in plain words. One INFO note per code (no level effect), naming each
     * file once. File names stay raw here; every output escapes the detail.
     */
    private fun notListed(diagnostics: List<AnalyzerDiagnostic>): List<CoverageSignal> = diagnostics
        .filter { it.status == DiagnosticStatus.SKIPPED && it.code in CodeMeanings.notListed }
        .groupBy { it.code }
        .map { (code, same) ->
            val files = same.flatMap { it.affectedFiles }.distinct().sorted()
            val label = if (files.size == 1) "File" else "Files"
            CoverageSignal(code, "${CodeMeanings.of(code).text} $label: ${capped(files)}", null, files)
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
        if (missing) s += manifestClassesMissing(e, named || decryptor || loader || offChainDex, t)
        s += loaderSignals(e)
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
        val calledNote = called(e)
        e.protectorNames.forEach { n -> s += CoverageSignal(PROTECTOR_NAMED + n, "protector named by a knowledge rule; $calledNote", protectorLevel, emptyList()) }
        if (generic) s += CoverageSignal(PROTECTOR_GENERIC, "generic protector signals; $calledNote", protectorLevel, emptyList())

        val mainTotal = (e.codeAnalysed + e.codeNotAnalysed).sumOf { it.bytes }
        val analysed = e.codeAnalysed.sumOf { it.bytes } + (e.codeNotAnalysed + e.runtimeCode).sumOf { it.analysedBytes }
        val byFramework = e.runtimeCode.filter { it.framework != null }.groupBy { it.framework }
        for (f in Framework.entries) {
            val code = byFramework[f].orEmpty()
            if (f !in e.frameworks && code.isEmpty()) continue
            val unread = code.sumOf { it.bytes - it.analysedBytes }
            // React Native without a bundle: it has another name or is downloaded, so the share below says nothing about it.
            val noBundle = f == Framework.RN && code.isEmpty()
            val detail = buildString {
                append("${f.display}: ${f.notAnalysed} is not analysed${f.exception} ($unread code bytes, ${CoverageNotes.CODE_WORD} $mainTotal)")
                if (noBundle) append("; $NO_BUNDLE")
                if (f == Framework.FLUTTER) append("; ${CoverageNotes.FLUTTER_PLUGIN_DEX}")
            }
            // A.15: MINIMAL if its code bytes that were not analysed exceed the main (DEX) code bytes; otherwise the code share
            // decides. React Native code is never FULL (H08b): only calls into three libraries are read.
            val affects = when {
                unread > mainTotal -> CoverageLevel.MINIMAL
                f == Framework.RN -> CoverageLevel.REDUCED
                else -> null
            }
            s += CoverageSignal(f.signal, detail, affects, code.map { it.entry }.sorted().distinct())
            notAnalysed += CoverageNotes.frameworkNotAnalysed(f)
        }
        // A high-entropy entry can be framework code too (Hermes magic): it counts once.
        val counted = e.runtimeCode.mapTo(HashSet()) { it.entry }
        val total = mainTotal + e.runtimeCode.sumOf { it.bytes } +
            if (encrypted) e.highEntropyAssets.filter { it.entry !in counted }.sumOf { it.bytes } else 0
        s += share(e, analysed, total, t)
        return EvidenceResult(s, analysed, total, notAnalysed)
    }

    /**
     * A.15 for class loaders (C07): at most one REDUCED `DYNAMIC-LOAD`, and one `DYNAMIC-LOAD-LIBRARY` note for the
     * `PathClassLoader`, `DelegateLastClassLoader` and `BaseDexClassLoader` sites of known libraries. Only
     * [CoverageEvidence.dexLoaderEntries] feeds other rules. A constructed loader is no proof that code is loaded.
     */
    private fun loaderSignals(e: CoverageEvidence): List<CoverageSignal> = buildList {
        val (lowering, notes) = e.loaderSites.partition { it.lowersLevel }
        val input = if (e.codeRequired) "library" else "app"
        if (e.dexLoaderEntries.isNotEmpty() || lowering.isNotEmpty()) {
            val files = (e.dexLoaderEntries + lowering.map { it.entry }).distinct().sorted()
            val lead = "the $input can load more code while it runs; such code may be missing from this list. " +
                "Ask the vendor what is loaded. Found: "
            add(CoverageSignal(DYNAMIC_LOAD, loaderText(lead, lowering, e.loaderSitesNotListed, files), CoverageLevel.REDUCED, files))
        }
        if (notes.isNotEmpty()) {
            val files = notes.map { it.entry }.distinct().sorted()
            val lead = "a known library can load more code while the $input runs (note only): "
            add(CoverageSignal(DYNAMIC_LOAD_LIBRARY, loaderText(lead, notes, e.loaderNotesNotListed, files), null, files))
        }
    }

    /**
     * `<lead><loader> in <file>: <methods>; ...`: at most [MAX_NAMED] methods, fewer when the names are long. A file path
     * and, if needed, the first method keep their end, so that the method and "and N more" are never cut off with the
     * detail (outputs cut at [DETAIL_CHARS]).
     */
    private fun loaderText(lead: String, sites: List<LoaderSite>, notListed: Int, files: List<String>): String {
        if (sites.isEmpty()) return "${lead}DexClassLoader / InMemoryDexClassLoader in ${capped(files.map { tail(it, MAX_PATH_CHARS) })}"
        val text = StringBuilder(lead)
        var shown = 0
        var group: Pair<CodeLoader, String>? = null
        for (site in sites.sortedWith(compareBy<LoaderSite> { it.loader }.thenBy { it.entry }.thenBy { it.method })) {
            if (shown == MAX_NAMED) break
            val next = site.loader to site.entry
            val before = when {
                next == group -> ", "
                else -> (if (group == null) "" else "; ") + "${site.loader.name} in ${tail(site.entry, MAX_PATH_CHARS)}: "
            }
            val room = DETAIL_CHARS - MORE_CHARS - text.length - before.length
            if (shown > 0 && site.method.length > room) break
            text.append(before).append(tail(site.method, room))
            group = next
            shown++
        }
        val more = sites.size + notListed - shown
        if (more > 0) text.append(" and $more more")
        return text.toString()
    }

    /** The last [max] characters of [value], an ellipsis first when something is left out. */
    private fun tail(value: String, max: Int): String {
        if (value.length <= max) return value
        var from = value.length - max + 1
        if (value[from].isLowSurrogate()) from++
        return "\u2026" + value.substring(from)
    }

    /**
     * A.15 `MANIFEST-CLASSES-MISSING` (changed 26 Dec 2026, C01). MINIMAL when the `Application` class or a launcher
     * activity is missing, or more than `manifest-missing-minimal-above-bp` of the classes. With another protector signal
     * ([protector]: named protector, `OBF-DECRYPTOR`, `DYNAMIC-LOAD`) MINIMAL when the code that was read calls almost no
     * cryptography, else REDUCED. Without one a note (leftover components of unpacked apps, e.g. K-9 Mail). Every form
     * names the classes, entry points first.
     */
    private fun manifestClassesMissing(e: CoverageEvidence, protector: Boolean, t: CoverageThresholds): CoverageSignal {
        val (level, why) = when {
            e.manifestEntryPointsMissing.isNotEmpty() ->
                CoverageLevel.MINIMAL to ", including the application class or a launcher activity: code loaded at runtime / packed"
            e.manifestClassesMissing.size * FULL_SHARE_BP > e.manifestCodeClasses * t.manifestMissingMinimalAboveBp ->
                CoverageLevel.MINIMAL to ", more than ${CoverageNotes.share(t.manifestMissingMinimalAboveBp)}% of them: code loaded at runtime / packed"
            !protector -> null to ", not an entry point and no other protector signal (note only)"
            e.calledNonLibrary < t.protectorMinCalled ->
                CoverageLevel.MINIMAL to ", with code loading, a protector or string decryption, and only ${called(e)}: code loaded at runtime / packed"
            else ->
                CoverageLevel.REDUCED to ", with code loading, a protector or string decryption: this inventory is a lower bound"
        }
        val names = (e.manifestEntryPointsMissing + e.manifestClassesMissing).distinct()
        return CoverageSignal(MANIFEST_CLASSES_MISSING,
            "${e.manifestClassesMissing.size} of ${e.manifestCodeClasses} manifest class(es) not defined in any loaded ${CoverageNotes.CODE_WORD}$why: ${capped(names)}",
            level, e.manifestEntries)
    }

    private fun called(e: CoverageEvidence): String = "${e.calledNonLibrary} CALLED occurrence(s) in non-library ${e.codeWord}"

    /** At most [MAX_NAMED] names, then "and N more". */
    private fun capped(names: List<String>): String =
        names.take(MAX_NAMED).joinToString(", ") + if (names.size > MAX_NAMED) " and ${names.size - MAX_NAMED} more" else ""

    private fun share(e: CoverageEvidence, analysed: Long, total: Long, t: CoverageThresholds): CoverageSignal {
        if (total == 0L) {
            return if (e.codeRequired) {
                CoverageSignal(NO_CODE_FOUND, "no class code was found", CoverageLevel.MINIMAL, emptyList())
            } else if (!e.hasCode || e.manifestCodeClasses == 0) {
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

    /** The Hermes details are the same for files with the same fault, so the files are named once they are merged. */
    private fun nameFiles(signals: List<CoverageSignal>): List<CoverageSignal> = signals.map {
        if (it.code.startsWith(CoverageNotes.HERMES)) it.copy(detail = "${it.detail} File(s): ${capped(it.entries)}") else it
    }.sortedWith(ModelOrder.signal)

    /** One signal per (code, detail): entries joined, the strongest level kept; sorted as [ModelOrder.signal]. */
    private fun merge(signals: List<CoverageSignal>): List<CoverageSignal> =
        signals.groupBy { it.code to it.detail }.values.map { same ->
            val first = same.first()
            CoverageSignal(first.code, first.detail, same.mapNotNull { it.affects }.maxByOrNull { it.ordinal }, same.flatMap { it.entries }.sorted().distinct())
        }.sortedWith(ModelOrder.signal)
}
