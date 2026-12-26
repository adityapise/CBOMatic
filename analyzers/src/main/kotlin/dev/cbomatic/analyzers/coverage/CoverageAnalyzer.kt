package dev.cbomatic.analyzers.coverage

import dev.cbomatic.analyzers.dex.DexAnalyzer
import dev.cbomatic.analyzers.dex.DexFacts
import dev.cbomatic.analyzers.dex.DexSet
import dev.cbomatic.analyzers.manifest.ManifestAnalyzer
import dev.cbomatic.api.AnalysisContext
import dev.cbomatic.api.Analyzer
import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.CodeEntry
import dev.cbomatic.api.CoverageEvidence
import dev.cbomatic.api.DotnetStoreEntry
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.FactKey
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.ObfuscationEvidence
import dev.cbomatic.api.Platform
import dev.cbomatic.api.WorkUnit

/**
 * Coverage measurement (§5.7, §3.3 item 17). Runs after the manifest and DEX analyzers; one unit per input that reads
 * only the leading bytes of large assets (entropy) and of .NET store candidates (magic). It emits no findings and no
 * level: [CoverageEvidence] goes to the engine, whose pure level function applies A.15.
 */
public class CoverageAnalyzer : Analyzer {
    override val id: String = ID
    override val version: Int = 1
    override val platforms: Set<Platform> = setOf(Platform.ANDROID)
    override val requires: Set<FactKey<*>> = setOf(ManifestAnalyzer.MANIFESTS, DexAnalyzer.DEX_FACTS)
    override val produces: Set<FactKey<*>> = emptySet()

    override fun accepts(a: ArtifactView): Boolean = a.kind in KINDS

    override fun units(a: ArtifactView, ctx: AnalysisContext): List<WorkUnit> {
        val t = ctx.thresholds.coverage
        val read = assetCandidates(a.entries(), ctx) + FrameworkDetect.storeCandidates(a.entries(), ctx.knowledge.frameworks)
            .filter { it.layout.container != DotnetStoreEntry.DISCRETE }.map { it.entry }
        val entries = read.distinct().sortedWith(compareBy<EntryRef> { it.container }.thenBy { it.path })
        return listOf(WorkUnit(id, UNIT, entries, entries.sumOf { minOf(it.size, t.highEntropyWindowBytes.toLong()) }))
    }

    override fun analyze(unit: WorkUnit, a: ArtifactView, ctx: AnalysisContext): AnalyzerResult =
        AnalyzerResult(emptyList(), emptyList(), emptyList(), coverageEvidence = measure(a, ctx))

    /** Everything the level needs, from facts and entry names; reads asset prefixes and store magics only. */
    public fun measure(a: ArtifactView, ctx: AnalysisContext): CoverageEvidence {
        val t = ctx.thresholds.coverage
        val entries = a.entries()
        val dex = ctx.facts(DexAnalyzer.DEX_FACTS)
        val byEntry = dex.associateBy { it.entry }
        val chain = DexSet.plan(entries).chain
        val (analysed, notAnalysed) = chain.partition { e -> byEntry[e.display]?.offChain == false }
        val chainFacts = analysed.mapNotNull { byEntry[it.display] }
        val classes = chainFacts.flatMap { it.definedClasses }.toSet()
        val frameworks = FrameworkDetect.detect(entries, classes, ctx.knowledge.frameworks) { c -> storeHasMagic(a, c, ctx) }
        val manifests = ctx.fact(ManifestAnalyzer.MANIFESTS)
        // The check needs every chain DEX file: a missing one would make its classes look absent (its failure is a signal).
        val check = ManifestDexCheck.check(manifests, classes.takeIf { notAnalysed.isEmpty() })
        val high = assetCandidates(entries, ctx).filter { it.display !in frameworks.codePaths }.mapNotNull { e ->
            val prefix = a.open(e).use { it.readNBytes(t.highEntropyWindowBytes) }
            if (EncryptedAssets.isHighEntropy(prefix, t.highEntropyAssetBits)) CodeEntry(e.display, e.size) else null
        }
        return CoverageEvidence(
            dexAnalysed = analysed.map { CodeEntry(it.display, it.size) }.sortedBy { it.entry },
            dexNotAnalysed = notAnalysed.map { CodeEntry(it.display, it.size) }.sortedBy { it.entry },
            runtimeCode = frameworks.code,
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
        )
    }

    /** Cut item 13: the obfuscation counts of the ART chain; null when no chain DEX file computed them. */
    private fun obfuscation(chain: List<DexFacts>): ObfuscationEvidence? {
        val files = chain.mapNotNull { it.obfuscation }
        return if (files.isEmpty()) null else Obfuscation.merge(files)
    }

    private fun assetCandidates(entries: List<EntryRef>, ctx: AnalysisContext): List<EntryRef> =
        entries.filter { EncryptedAssets.isCandidate(it, ctx.thresholds.coverage.highEntropyAssetMinBytes) }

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
        private val KINDS = setOf(InputKind.APK, InputKind.APKS, InputKind.AAB, InputKind.SPLIT_SET)
        private const val BYTE_MASK = 0xff

        /** Store format versions 1 (.NET 8), 2 (.NET 9), 3 (.NET 10–11) in the low byte (M0-11 Table F9-3). */
        private val STORE_VERSIONS = 1..3
    }
}
