package dev.cbomatic.engine.ingest

import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.CbomaticInternalException
import dev.cbomatic.api.CodeMeanings
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.InputFact
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.Limits
import dev.cbomatic.api.ModelOrder
import dev.cbomatic.api.ModelOrder.sortedDistinct
import dev.cbomatic.api.ObjectLimits
import dev.cbomatic.api.SplitPieceIdentity
import dev.cbomatic.api.SplitPieceInspector
import java.nio.file.Files
import java.nio.file.Path
import java.util.ServiceLoader
import java.util.concurrent.atomic.AtomicLong

/** What ingest found, before any analyzer runs. */
public data class IngestResult(
    val kind: InputKind?,
    val signals: List<CoverageSignal>,
    /** `--force-anomalous` was needed: CBOM `cbomatic:anomalousInput=true`. */
    val anomalousInput: Boolean,
    val janus: InputFact?,
    /** `CBM-W007`, `CBM-W008`. */
    val warnings: List<String>,
    /** `--max-entries` hit from the top-level EOCD count; nothing can be analysed. */
    val entryLimitHit: Boolean,
    /** Display names of entries the view hides (encrypted or unknown method on an entry that is not needed). */
    val skippedEntries: Set<String>,
    /** "" plus `base/`-style AAB modules or the scanned `.apks` splits, sorted. */
    val containers: List<String> = listOf(""),
    /** One per limit that kept a nested archive or `toc.pb` out of the scan (§4.7); each makes the scan partial. */
    val diagnostics: List<AnalyzerDiagnostic> = emptyList(),
)

/** One container of the view: a nested archive, or a folder (`base/`) of the top-level archive. */
public data class ContainerRef(val id: String, val archive: ZipArchive, val prefix: String)

/**
 * Ingest checks (§4.6, A.19): Janus, zip structure, input kind, installability of the top level and of every
 * nested split, `toc.pb`. Throws [IngestException] for exit 2 unless `--force-anomalous` turns a libziparchive
 * failure into a signal.
 */
public object Ingest {
    public fun check(path: Path, limits: Limits, objectLimits: ObjectLimits, spillDir: Path?, forceAnomalous: Boolean): IngestResult =
        open(path, limits, objectLimits, spillDir, forceAnomalous).use { it.result }

    /** Opens the archive and every nested container and runs all checks; the caller closes the result. */
    public fun open(path: Path, limits: Limits, objectLimits: ObjectLimits, spillDir: Path?, forceAnomalous: Boolean): Opened {
        if (!Files.isRegularFile(path) || !Files.isReadable(path)) throw IngestException(IngestCodes.MISSING, "INPUT-MISSING", "cannot read the input")
        val fileName = path.fileName.toString()
        val top = ZipArchive.open(path, limits)
        val nested = mutableListOf<ZipArchive>()
        try {
            val janus = if (JanusCheck.isPolyglot(top.fileHead(4))) JanusCheck.finding(fileName) else null
            if (top.entryLimitHit) {
                val s = CoverageSignal(IngestCodes.LIMIT_HIT, IngestCodes.LIMIT_ENTRIES, CoverageLevel.REDUCED, emptyList())
                return Opened(top, nested, IngestResult(null, listOf(s), false, janus, emptyList(), true, emptySet()), emptyList())
            }
            val kind = InputKindDetector.detect(top)
            // Android's install rules do not apply to a library: it has its own reader and its own refusals.
            if (kind.isLibrary) {
                top.close()
                return openLibrary(path, kind, limits, objectLimits, spillDir)
            }
            val review = Review(forceAnomalous, janus != null)
            review.archive(top, NeededEntries.of(kind, top.entries.map { it.name }), "")
            val containers = mutableListOf(ContainerRef("", top, ""))
            val warnings = mutableListOf<String>()
            val opener = NestedOpener(limits, objectLimits, spillDir)
            when (kind) {
                InputKind.AAB -> moduleNames(top).forEach { containers += ContainerRef(it, top, it) }
                InputKind.APKS -> {
                    val names = top.entries.map { it.name }.toSet()
                    var tocLimit = false
                    val toc = top["toc.pb"]?.takeIf { it.name !in review.skipped }?.let { e ->
                        try {
                            TocCheck.apkPaths(top.bytes(e, minOf(limits.maxEntryBytes, NestedOpener.IN_MEMORY_BYTES)), limits)
                        } catch (x: ZipLimitException) {
                            tocLimit = true
                            review.limit(x.code, x.entry)
                            null
                        } catch (_: ZipEntryCorruptException) {
                            null
                        }
                    }
                    if (toc == null && !tocLimit) {
                        review.signals += CoverageSignal("TOC-UNREADABLE", "toc.pb", CoverageLevel.REDUCED, listOf("toc.pb"))
                    } else {
                        val missing = toc.orEmpty().filter { it !in names }
                        if (missing.isNotEmpty()) {
                            warnings += CodeMeanings.line(IngestCodes.SPLITS_MISSING, missing.joinToString(", "))
                            review.signals += CoverageSignal("SPLITS-MISSING", "split set incomplete", CoverageLevel.REDUCED, missing)
                        }
                    }
                    for (apk in apksToScan(names)) {
                        val e = top[apk] ?: continue
                        if (apk in review.skipped) continue
                        val inner = try {
                            opener.open(top, e, 2, apk) ?: continue
                        } catch (x: ZipLimitException) {
                            review.limit(x.code, apk)
                            continue
                        } catch (x: ZipEntryCorruptException) {
                            throw IngestException(IngestCodes.NOT_INSTALLABLE, x.code, "Android would refuse this file in $apk")
                        }
                        nested += inner
                        if (inner.entryLimitHit) {
                            review.limit(IngestCodes.LIMIT_ENTRIES, apk)
                            continue
                        }
                        review.archive(inner, NeededEntries.of(InputKind.APK, inner.entries.map { it.name }), "$apk!/")
                        containers += ContainerRef(apk, inner, "")
                    }
                }
                else -> Unit
            }
            opener.signals.forEach { s -> s.entries.forEach { review.limit(checkNotNull(s.detail), it) } }
            if (review.problems) warnings += CodeMeanings.line(IngestCodes.FORCED_WARNING)
            val merged = merge(review.signals)
            val result = IngestResult(kind, merged, review.problems, janus, warnings.sorted(), false, review.skipped.toSortedSet(),
                containers.map { it.id }.sorted(), review.limits.map { (code, files) -> AnalyzerDiagnostic("ingest", code, DiagnosticStatus.BUDGET_EXCEEDED, files.sorted()) })
            return Opened(top, nested, result, containers.sortedBy { it.id })
        } catch (t: Throwable) {
            nested.forEach { it.close() }
            top.close()
            throw t
        }
    }

    private fun openLibrary(path: Path, kind: InputKind, limits: Limits, objectLimits: ObjectLimits, spillDir: Path?): Opened {
        val lib = LibraryIngest.open(path, limits, objectLimits, spillDir)
        val containers = lib.containers
        // Entries the zip reader cannot open are not shown; the library reader already signalled them.
        val skipped = containers.flatMap { c ->
            val label = if (c.id.isEmpty()) "" else "${c.id}!/"
            c.archive.entries.filter { it.encrypted || !it.supportedMethod }.map { label + it.name }
        }.toSortedSet()
        val result = IngestResult(kind, lib.signals, false, null, emptyList(), false, skipped, containers.map { it.id }.sorted(), lib.diagnostics)
        val top = containers.first { it.id.isEmpty() }
        return Opened(top.archive, containers.map { it.archive } - top.archive, result, containers.sortedBy { it.id })
    }

    public fun check(
        set: SplitSetInput, limits: Limits, objectLimits: ObjectLimits, forceAnomalous: Boolean, inspector: SplitPieceInspector = inspector(),
    ): IngestResult = openSet(set, limits, objectLimits, forceAnomalous, inspector).use { it.result }

    /**
     * An installed split set (§4.6): every piece is opened like a top-level APK (one inflation total for all of them)
     * and scanned like an `.apks` split. Exactly one piece without a manifest `split` is the base; package, versionCode
     * and signer certificates must agree (else `CBM-E016`); split types the base requires and no piece provides give
     * `CBM-W007` and `SPLITS-MISSING`.
     */
    public fun openSet(
        set: SplitSetInput, limits: Limits, objectLimits: ObjectLimits, forceAnomalous: Boolean, inspector: SplitPieceInspector = inspector(),
    ): Opened {
        val archives = mutableListOf<ZipArchive>()
        try {
            val inflated = AtomicLong()
            val review = Review(forceAnomalous, false)
            val containers = mutableListOf<ContainerRef>()
            val identities = sortedMapOf<String, SplitPieceIdentity?>()
            var janus: InputFact? = null
            var entriesLeft = limits.maxEntries
            for (path in set.pieces) {
                val name = path.fileName.toString()
                if (!Files.isRegularFile(path) || !Files.isReadable(path)) throw IngestException(IngestCodes.MISSING, "INPUT-MISSING", "cannot read the input")
                val z = ZipArchive.open(FileSource(path), limits.copy(maxEntries = entriesLeft), inflated, "$name!/")
                archives += z
                entriesLeft -= z.entries.size
                if (janus == null && JanusCheck.isPolyglot(z.fileHead(4))) janus = JanusCheck.finding(name)
                if (z.entryLimitHit) {
                    review.limit(IngestCodes.LIMIT_ENTRIES, name)
                    continue
                }
                if (InputKindDetector.detect(z) != InputKind.APK) throw mismatch(NOT_APK, "every file of a split set must be an APK")
                val label = "$name!/"
                review.archive(z, NeededEntries.of(InputKind.APK, z.entries.map { it.name }), label)
                containers += ContainerRef(name, z, "")
                val hidden = review.skipped.filter { it.startsWith(label) }.map { it.removePrefix(label) }.toSet()
                identities[name] = inspector.inspect(ZipArtifactView(z, InputKind.APK, name, "", hidden), limits)
            }
            val read = identities.filterValues { it != null }.mapValues { checkNotNull(it.value) }
            val bases = read.filterValues { it.split == null }
            if (bases.size != 1) throw mismatch(if (bases.isEmpty()) SplitSetInput.NO_BASE else TWO_BASES, "exactly one base APK is needed")
            val base = bases.values.single()
            if (read.values.any { it.packageName != base.packageName }) throw mismatch(PACKAGE_MISMATCH, "the package names differ")
            if (read.values.any { it.versionCode != base.versionCode }) throw mismatch(VERSION_MISMATCH, "the versionCodes differ")
            if (read.values.any { it.signerCertSha256 != base.signerCertSha256 }) throw mismatch(SIGNER_MISMATCH, "the signing certificates differ")
            val warnings = mutableListOf<String>()
            val provided = read.values.flatMap { it.splitTypes }.toSet()
            val missing = base.requiredSplitTypes.filter { it !in provided }
            val noneGiven = base.requiredSplitTypes.isEmpty() && base.playSplitsRequired && read.size == 1
            if (missing.isNotEmpty() || noneGiven) {
                val what = if (noneGiven) "the base APK requires split APKs and none was given" else "split types ${missing.joinToString(", ")}"
                warnings += CodeMeanings.line(IngestCodes.SPLITS_MISSING, what)
                review.signals += CoverageSignal("SPLITS-MISSING", "split set incomplete", CoverageLevel.REDUCED, missing.ifEmpty { listOf(bases.keys.single()) })
            }
            if (set.ignored.isNotEmpty()) review.signals += CoverageSignal(IGNORED, ignoredNote(set.ignored), null, set.ignored)
            if (review.problems) warnings += CodeMeanings.line(IngestCodes.FORCED_WARNING)
            val baseArchive = containers.first { it.id == bases.keys.single() }.archive
            val all = listOf(ContainerRef("", baseArchive, "")) + containers.sortedBy { it.id }
            val result = IngestResult(InputKind.SPLIT_SET, merge(review.signals), review.problems, janus, warnings.sorted(), false, review.skipped.toSortedSet(),
                all.map { it.id }.sorted(), review.limits.map { (code, files) -> AnalyzerDiagnostic("ingest", code, DiagnosticStatus.BUDGET_EXCEEDED, files.sorted()) })
            return Opened(baseArchive, archives - baseArchive, result, all)
        } catch (t: Throwable) {
            archives.forEach { it.close() }
            throw t
        }
    }

    /** The Android analyzers' [SplitPieceInspector] (`ServiceLoader`; the engine never depends on `:analyzers`, §4.1). */
    public fun inspector(): SplitPieceInspector = ServiceLoader.load(SplitPieceInspector::class.java).firstOrNull()
        ?: throw CbomaticInternalException("CBM-E000", "no split piece inspector on the class path")

    private fun mismatch(detail: String, message: String) = IngestException(IngestCodes.SPLIT_SET, detail, message)

    private fun merge(signals: List<CoverageSignal>): List<CoverageSignal> = signals.groupBy { it.code to it.detail }.map { (k, list) ->
        CoverageSignal(k.first, k.second, list.first().affects, list.flatMap { it.entries }.sortedDistinct())
    }.sortedDistinct(ModelOrder.signal)

    public const val NOT_APK: String = "SPLIT-NOT-APK"
    public const val TWO_BASES: String = "SPLIT-TWO-BASES"
    public const val PACKAGE_MISMATCH: String = "SPLIT-PACKAGE-MISMATCH"
    public const val VERSION_MISMATCH: String = "SPLIT-VERSION-MISMATCH"
    public const val SIGNER_MISMATCH: String = "SPLIT-SIGNER-MISMATCH"

    /** A note (no level change): files in the folder that are not pieces of the split set. */
    public const val IGNORED: String = "SPLIT-SET-IGNORED"
    public const val IGNORED_NOTE: String = "files in the folder that are not base.apk or split_*.apk were not scanned"

    /** At most this many ignored names in the note's text (a display limit, not a tunable; all are in `entries`). */
    private const val IGNORED_SHOWN = 10

    /** [IGNORED_NOTE] with the names: signal entries reach no output, the detail reaches all of them. */
    public fun ignoredNote(names: List<String>): String {
        val more = if (names.size > IGNORED_SHOWN) " and ${names.size - IGNORED_SHOWN} more" else ""
        return "$IGNORED_NOTE: ${names.take(IGNORED_SHOWN).joinToString(", ")}$more"
    }

    /** `.apks`: every `splits/<name>.apk` of every variant; without splits `universal.apk`; never `standalones/` (A.19). */
    public fun apksToScan(names: Set<String>): List<String> {
        val splits = names.filter { Regex("^splits/[^/]+\\.apk$").matches(it) }.sorted()
        return splits.ifEmpty { listOf("universal.apk").filter { it in names } }
    }

    /** AAB modules: top-level folders with `manifest/AndroidManifest.xml`, as `base/` (§4.6). */
    public fun moduleNames(top: ZipArchive): List<String> =
        top.entries.mapNotNull { Regex("^([^/]+/)manifest/AndroidManifest\\.xml$").find(it.name)?.groupValues?.get(1) }.distinct().sorted()

    /** Installability review shared by the top level and nested splits. */
    private class Review(private val force: Boolean, private val janus: Boolean) {
        val signals = mutableListOf<CoverageSignal>()
        val skipped = mutableSetOf<String>()
        var problems = false

        /** Bytes inflated by the CRC checks of all archives of this ingest: at most one extra inflation limit. */
        private val checked = AtomicLong()

        /** Limit code to the entries it kept out of the scan. */
        val limits = sortedMapOf<String, MutableSet<String>>()

        fun limit(code: String, entry: String) {
            limits.getOrPut(code) { mutableSetOf() } += entry
            signals += CoverageSignal(IngestCodes.LIMIT_HIT, code, CoverageLevel.REDUCED, listOf(entry))
        }

        fun archive(z: ZipArchive, needed: Set<String>, label: String) {
            val found = z.problems.toMutableList()
            for (e in z.entries) {
                val display = label + e.name
                if (e.encrypted && e.name in needed) throw IngestException(IngestCodes.ENCRYPTED, "ZIP-ENCRYPTED-ENTRY", "pass the unencrypted build")
                if (!e.supportedMethod && e.name in needed) found += ZipProblem("ZIP-UNKNOWN-METHOD", e.name)
                if (e.encrypted || !e.supportedMethod) skipped += display
                if (e.encrypted && e.name !in needed) signals += anomaly("ZIP-ENCRYPTED-ENTRY", display)
                if (!e.encrypted && !e.supportedMethod && e.name !in needed) signals += anomaly("ZIP-UNKNOWN-METHOD", display)
            }
            z.anomalies.forEach { (d, entry) -> signals += anomaly(d, entry?.let { label + it }) }
            // Android's class loader and this reader agree; Java's ZipFile or an older Android read other entries (A.19).
            val archiveName = label.removeSuffix("!/").ifEmpty { null }
            if (z.unreadDirectory) signals += anomaly("ZIP-CD-COUNT: other zip readers may see entries that were not scanned", archiveName)
            if (z.zip64Conflict) signals += anomaly("ZIP-ZIP64-CONFLICT: another Android version may run other code than was scanned", archiveName)
            wrongCrc(z, label)
            if (found.isEmpty()) return
            if (!force) {
                val where = if (label.isEmpty()) "" else " in ${label.removeSuffix("!/")}"
                val janusNote = if (janus && label.isEmpty()) " (${JanusCheck.RULE})" else ""
                throw IngestException(
                    IngestCodes.NOT_INSTALLABLE, found.first().detail, "Android would refuse this file$where$janusNote; --force-anomalous scans anyway",
                )
            }
            problems = true
            found.forEach { signals += anomaly(it.detail, it.entry?.let { n -> label + n } ?: label.removeSuffix("!/").ifEmpty { null }) }
        }

        /** ART runs a chain DEX whatever its CRC says, so it is treated as code, and the report says that the CRC is wrong. */
        private fun wrongCrc(z: ZipArchive, label: String) {
            for (name in NeededEntries.dexChain(z.entries.map { it.name }, "")) {
                val e = z[name] ?: continue
                if (e.encrypted || !e.supportedMethod || !z.acceptWrongCrc(e, checked)) continue
                val display = label + name
                signals += anomaly("ZIP-CRC-MISMATCH: $display has a wrong checksum; Android runs it anyway, so it is treated as code", display)
            }
        }

        private fun anomaly(detail: String, entry: String?) =
            CoverageSignal(IngestCodes.ANOMALOUS, detail, CoverageLevel.REDUCED, listOfNotNull(entry))
    }

    /** The open archives plus the ingest result; closing it closes every archive. */
    public class Opened(
        public val archive: ZipArchive,
        private val nested: List<ZipArchive>,
        public val result: IngestResult,
        public val containers: List<ContainerRef>,
    ) : AutoCloseable {
        override fun close() {
            nested.forEach { it.close() }
            archive.close()
        }
    }
}
