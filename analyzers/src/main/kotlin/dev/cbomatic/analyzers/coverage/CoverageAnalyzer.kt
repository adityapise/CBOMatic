package dev.cbomatic.analyzers.coverage

import dev.cbomatic.analyzers.dex.DexAnalyzer
import dev.cbomatic.analyzers.dex.DexFacts
import dev.cbomatic.analyzers.dex.DexSet
import dev.cbomatic.analyzers.dex.OutlineCallers
import dev.cbomatic.analyzers.library.LibraryCode
import dev.cbomatic.analyzers.library.LibraryFacts
import dev.cbomatic.analyzers.manifest.ManifestAnalyzer
import dev.cbomatic.analyzers.material.JsMaterial
import dev.cbomatic.api.AnalysisContext
import dev.cbomatic.api.Analyzer
import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.CodeEntry
import dev.cbomatic.api.CoverageEvidence
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.DotnetStoreEntry
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.FactKey
import dev.cbomatic.api.LoaderSite
import dev.cbomatic.api.ObfuscationEvidence
import dev.cbomatic.api.Platform
import dev.cbomatic.api.WorkUnit
import java.io.IOException

/**
 * Coverage measurement (§5.7, §3.3 item 17). Runs after the manifest and DEX analyzers; one unit per input that reads
 * only the leading bytes of large assets (entropy), of .NET store candidates and of every other entry (Hermes magic, and
 * [OtherCode]). It emits no findings and no level: [CoverageEvidence] and the signals of what it saw go to the engine,
 * whose pure level function applies A.15.
 */
public class CoverageAnalyzer : Analyzer {
    override val id: String = ID
    override val version: Int = 1
    override val platforms: Set<Platform> = setOf(Platform.ANDROID)
    override val requires: Set<FactKey<*>> = setOf(ManifestAnalyzer.MANIFESTS, DexAnalyzer.DEX_FACTS, LibraryFacts.KEY)
    override val produces: Set<FactKey<*>> = emptySet()

    override fun accepts(a: ArtifactView): Boolean = a.kind.isAndroidApp || a.kind.isLibrary

    override fun units(a: ArtifactView, ctx: AnalysisContext): List<WorkUnit> {
        val t = ctx.thresholds.coverage
        val windowed = assetCandidates(a.entries(), ctx) + FrameworkDetect.storeCandidates(a.entries(), ctx.knowledge.frameworks)
            .filter { it.layout.container != DotnetStoreEntry.DISCRETE }.map { it.entry }
        val large = windowed.toHashSet()
        val small = FrameworkDetect.magicCandidates(a.entries(), ctx.knowledge.frameworks).filter { it !in large }
        val entries = (large + small).sortedWith(compareBy<EntryRef> { it.container }.thenBy { it.path })
        val weight = large.sumOf { minOf(it.size, t.highEntropyWindowBytes.toLong()) } + small.size * FrameworkDetect.HERMES_MAGIC_BYTES.toLong() +
            a.entries().size * OtherCode.HEAD_BYTES.toLong()
        return listOf(WorkUnit(id, UNIT, entries, weight))
    }

    override fun analyze(unit: WorkUnit, a: ArtifactView, ctx: AnalysisContext): AnalyzerResult {
        val unread = sortedSetOf<String>()
        val signals = mutableListOf<CoverageSignal>()
        val evidence = measure(a, ctx, unread, signals)
        if (unread.isEmpty()) return AnalyzerResult(emptyList(), signals, emptyList(), coverageEvidence = evidence)
        // One message for all of them: an archive can hold very many such entries.
        // Files under assets/ and res/raw/ first: code or encrypted data is more likely there.
        val names = unread.sortedBy { name -> ASSET_FOLDERS.none { it in name } }.take(MAX_UNREAD_NAMES).sorted()
        val detail = "${unread.size} file(s) could not be read, so they were not checked for code or encryption"
        return AnalyzerResult(
            emptyList(),
            signals + CoverageSignal(UNREAD, detail, CoverageLevel.REDUCED, names),
            listOf(AnalyzerDiagnostic(id, UNREAD, DiagnosticStatus.FAILED, names)),
            coverageEvidence = evidence,
        )
    }

    /** Everything the level needs, from facts and entry names; reads asset prefixes and magics only. */
    public fun measure(a: ArtifactView, ctx: AnalysisContext): CoverageEvidence = measure(a, ctx, mutableSetOf(), mutableListOf())

    /** [unread] receives the entries whose first bytes could not be read, [signals] what [OtherCode] saw. */
    private fun measure(
        a: ArtifactView, ctx: AnalysisContext, unread: MutableSet<String>, signals: MutableList<CoverageSignal>,
    ): CoverageEvidence {
        if (a.kind.isLibrary) return library(a, ctx, unread, signals)
        val t = ctx.thresholds.coverage
        val entries = a.entries()
        val dex = ctx.facts(DexAnalyzer.DEX_FACTS)
        val byEntry = dex.associateBy { it.entry }
        val chain = DexSet.plan(entries).chain
        val (analysed, notAnalysed) = chain.partition { e -> byEntry[e.display]?.offChain == false }
        val chainFacts = analysed.mapNotNull { byEntry[it.display] }
        val classes = chainFacts.flatMap { it.definedClasses }.toSet()
        val frameworks = FrameworkDetect.detect(entries, classes, ctx.knowledge.frameworks, { c -> storeHasMagic(a, c, ctx) }) { e ->
            JsMaterial.isHbc(head(a, e, FrameworkDetect.HERMES_MAGIC_BYTES, unread))
        }
        val manifests = ctx.fact(ManifestAnalyzer.MANIFESTS)
        // The check needs every chain DEX file: a missing one would make its classes look absent (its failure is a signal).
        val check = ManifestDexCheck.check(manifests, classes.takeIf { notAnalysed.isEmpty() })
        val high = highEntropy(a, ctx, frameworks.codePaths, unread)
        val other = otherCode(a, frameworks.codePaths, unread, signals)
        // A03e: a helper's callers are all seen only when every DEX file was read and no code lies outside the chain.
        val allRead = DexSet.plan(entries).let { plan -> plan.offChain.isEmpty() && plan.chain.all { it.display in byEntry } } &&
            signals.none { it.code in UNREAD_DEX } && unread.isEmpty()
        val loaderFacts = OutlineCallers.join(dex, allRead)
        return CoverageEvidence(
            codeAnalysed = analysed.map { CodeEntry(it.display, it.size) }.sortedBy { it.entry },
            codeNotAnalysed = notAnalysed.map { CodeEntry(it.display, it.size) }.sortedBy { it.entry },
            runtimeCode = withOther(frameworks.code, other),
            frameworks = frameworks.frameworks,
            highEntropyAssets = high.sortedBy { it.entry },
            hasCode = manifests?.baseFacts?.model?.hasCode ?: true,
            manifestCodeClasses = check.needCode,
            manifestClassesMissing = check.missing,
            manifestEntries = check.manifests,
            manifestEntryPointsMissing = check.critical,
            protectorNames = ProtectorMatch.names(ctx.knowledge.protectors, entries, dex),
            calledNonLibrary = chainFacts.sumOf { it.calledOccurrencesNonLibrary },
            dexLoaderEntries = dex.filter { it.dexLoaderCalls > 0 }.map { it.entry }.sorted().distinct(),
            obfuscation = obfuscation(chainFacts),
            loaderSites = loaderSites(loaderFacts),
            loaderSitesNotListed = notListed(loaderFacts, lowering = true),
            loaderNotesNotListed = notListed(loaderFacts, lowering = false),
        )
    }

    /** Code found by name is left out, but not behind the Hermes magic: a packer can put it in front of its payload. */
    private fun highEntropy(a: ArtifactView, ctx: AnalysisContext, codePaths: Set<String>, unread: MutableSet<String>): List<CodeEntry> {
        val t = ctx.thresholds.coverage
        return assetCandidates(a.entries(), ctx).mapNotNull { e ->
            val prefix = head(a, e, t.highEntropyWindowBytes, unread)
            val listed = EncryptedAssets.isHighEntropy(prefix, t.highEntropyAssetBits) && (e.display !in codePaths || JsMaterial.isHbc(prefix))
            if (listed) CodeEntry(e.display, e.size) else null
        }
    }

    /**
     * An AAR or JAR: the code is its class files, counted in class-file bytes per jar, never the DEX made from them. A
     * jar whose class pass published nothing is not analysed at all. There is no manifest class to check.
     */
    private fun library(
        a: ArtifactView, ctx: AnalysisContext, unread: MutableSet<String>, signals: MutableList<CoverageSignal>,
    ): CoverageEvidence {
        val entries = a.entries()
        val facts = ctx.fact(LibraryFacts.KEY)
        val dex = ctx.facts(DexAnalyzer.DEX_FACTS)
        val analysedBy = facts?.jars.orEmpty().associate { it.container to it.analysedBytes }
        val (full, part) = entries.filter(LibraryCode::isClass).groupBy { it.container }.toSortedMap()
            .map { (container, list) ->
                val bytes = list.sumOf { it.size }
                CodeEntry(container.ifEmpty { a.fileName }, bytes, analysedBytes = minOf(analysedBy[container] ?: 0, bytes))
            }.partition { it.analysedBytes == it.bytes }
        val classes = dex.flatMap { it.definedClasses }.toSet()
        val frameworks = FrameworkDetect.detect(entries, classes, ctx.knowledge.frameworks, { c -> storeHasMagic(a, c, ctx) }) { e ->
            JsMaterial.isHbc(head(a, e, FrameworkDetect.HERMES_MAGIC_BYTES, unread))
        }
        val other = otherCode(a, frameworks.codePaths, unread, signals)
        // The app that uses a library can call its helpers: they stay as they are.
        val loaderFacts = OutlineCallers.join(dex, allRead = false)
        return CoverageEvidence(
            codeAnalysed = full.sortedBy { it.entry },
            codeNotAnalysed = part.sortedBy { it.entry },
            runtimeCode = withOther(frameworks.code, other),
            frameworks = frameworks.frameworks,
            highEntropyAssets = highEntropy(a, ctx, frameworks.codePaths, unread).sortedBy { it.entry },
            hasCode = true,
            manifestCodeClasses = 0,
            manifestClassesMissing = emptyList(),
            manifestEntries = emptyList(),
            protectorNames = ProtectorMatch.names(ctx.knowledge.protectors, entries, dex),
            calledNonLibrary = dex.sumOf { it.calledOccurrencesNonLibrary },
            dexLoaderEntries = dex.filter { it.dexLoaderCalls > 0 }.map { it.entry }.sorted().distinct(),
            obfuscation = obfuscation(dex),
            codeWord = "class",
            codeRequired = true,
            loaderSites = loaderSites(loaderFacts),
            loaderSitesNotListed = notListed(loaderFacts, lowering = true),
            loaderNotesNotListed = notListed(loaderFacts, lowering = false),
        )
    }

    private fun otherCode(
        a: ArtifactView, codePaths: Set<String>, unread: MutableSet<String>, signals: MutableList<CoverageSignal>,
    ): List<CodeEntry> {
        val found = OtherCode.scan(a, codePaths) { head(a, it, OtherCode.HEAD_BYTES, unread) }
        signals += found.signals
        return found.code
    }

    /** A file that a framework glob also matches counts once. */
    private fun withOther(framework: List<CodeEntry>, other: List<CodeEntry>): List<CodeEntry> =
        (framework + other).distinctBy { it.entry }.sortedBy { it.entry }

    private fun loaderSites(dex: List<DexFacts>): List<LoaderSite> = dex.flatMap { it.loaderSites }.sorted().distinct()

    private fun notListed(dex: List<DexFacts>, lowering: Boolean): Int = dex.sumOf { f ->
        val all = if (lowering) f.loaderSiteCount - f.loaderNoteCount else f.loaderNoteCount
        maxOf(0, all - f.loaderSites.count { it.lowersLevel == lowering })
    }

    /** Cut item 13: the obfuscation counts of the ART chain; null when no chain DEX file computed them. */
    private fun obfuscation(chain: List<DexFacts>): ObfuscationEvidence? {
        val files = chain.mapNotNull { it.obfuscation }
        return if (files.isEmpty()) null else Obfuscation.merge(files)
    }

    private fun assetCandidates(entries: List<EntryRef>, ctx: AnalysisContext): List<EntryRef> =
        entries.filter { EncryptedAssets.isCandidate(it, ctx.thresholds.coverage.highEntropyAssetMinBytes) }

    /**
     * The first [n] bytes of [e]. An entry that cannot be read (corrupt, encrypted, over a limit, temp file gone) gives
     * no bytes and goes to [unread]: one such entry among many must not lose the whole coverage measurement.
     */
    private fun head(a: ArtifactView, e: EntryRef, n: Int, unread: MutableSet<String>): ByteArray = try {
        a.open(e).use { it.readNBytes(n) }
    } catch (_: IOException) {
        unread += e.display
        ByteArray(0)
    }

    /** M0-11: `XABA` at offset 0 (raw), at the payload offset (ELF wrapper), or anywhere in the file (fallback scan). */
    private fun storeHasMagic(a: ArtifactView, c: FrameworkDetect.StoreCandidate, ctx: AnalysisContext): Boolean {
        val store = ctx.knowledge.frameworks.dotnetAssemblyStore ?: return false
        val magic = store.magic.toByteArray(Charsets.US_ASCII)
        val offset = store.payloadOffset
        return when (c.layout.container) {
            DotnetStoreEntry.RAW -> startsWith(a.open(c.entry).use { it.readNBytes(magic.size) }, magic, 0)
            DotnetStoreEntry.ELF_OFFSET -> startsWith(a.open(c.entry).use { it.readNBytes(offset + magic.size) }, magic, offset)
            DotnetStoreEntry.ELF_OFFSET_OR_SCAN -> {
                val b = a.bytes(c.entry, minOf(c.entry.size, ctx.limits.maxEntryBytes))
                // Fallback without the `_assembly_store` symbol: the magic followed by a plausible format version (1–3 | flags).
                startsWith(b, magic, offset) ||
                    (0..b.size - magic.size - 1).any { startsWith(b, magic, it) && (b[it + magic.size].toInt() and BYTE_MASK) in STORE_VERSIONS }
            }
            else -> false
        }
    }

    private fun startsWith(b: ByteArray, m: ByteArray, off: Int): Boolean = b.size >= off + m.size && m.indices.all { b[off + it] == m[it] }

    public companion object {
        public const val ID: String = "coverage"
        public const val UNIT: String = "coverage"
        /** Diagnostic code for entries this analyzer could not read. */
        public const val UNREAD: String = "COVERAGE-UNREAD"
        private const val MAX_UNREAD_NAMES = 10
        private val ASSET_FOLDERS = listOf("assets/", "res/raw/")
        /** [OtherCode] signals after which DEX code may be unread. */
        private val UNREAD_DEX = setOf(OtherCode.DEX_OTHER_NAME, OtherCode.DEX_IN_ARCHIVE, OtherCode.NOT_LISTED)
        private const val BYTE_MASK = 0xff

        /** Store format versions 1 (.NET 8), 2 (.NET 9), 3 (.NET 10–11) in the low byte (M0-11 Table F9-3). */
        private val STORE_VERSIONS = 1..3
    }
}
