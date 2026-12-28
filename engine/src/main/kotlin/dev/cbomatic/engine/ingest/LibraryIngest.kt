package dev.cbomatic.engine.ingest

import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.Limits
import dev.cbomatic.api.ModelOrder
import dev.cbomatic.api.ModelOrder.sortedDistinct
import dev.cbomatic.api.ObjectLimits
import java.nio.file.Files
import java.nio.file.Path

/** What a library archive is, by content. */
public enum class LibraryType { AAR, JAR }

/** One class file: entry [name] of the container [container] ("" = the input itself). */
public data class LibraryClass(val container: String, val name: String) {
    public val display: String get() = if (container.isEmpty()) name else "$container!/$name"
}

/**
 * Safe reading of an AAR or JAR (DESIGN Appendix D "AAR and JAR input"). An AAR is the input, its `classes.jar` and
 * its `libs/<name>.jar`; a JAR is the input alone. Nested archives go through [NestedOpener] (§4.7). No class is parsed
 * or run. Not reachable by users: [InputKindDetector] still answers `CBM-E002`.
 *
 * Android's install rules do not apply to libraries, so each [ZipProblem] code is decided on its own:
 *
 * | Code | Outcome |
 * |---|---|
 * | `ZIP-DUPLICATE` of a `.class`, of a jar that is opened or of the manifest | refused |
 * | `ZIP-DUPLICATE` of any other entry | `ANOMALOUS-INPUT` |
 * | `ZIP-PREAMBLE` | `ANOMALOUS-INPUT` |
 * | every other code (local header, offsets, bounds, names, trailing bytes) | refused |
 *
 * Also refused, because Java can then see other classes than this reader: `ZIP-CD-COUNT` (the directory holds more
 * than the EOCD counts), `ZIP-CD-GAP` (bytes between the directory and the EOCD) and `ZIP-ZIP64-CONFLICT` (the
 * classic EOCD and the ZIP64 record name different directories).
 *
 * An encrypted or unknown-method entry is refused when it must be read (class, opened jar, manifest), else a signal.
 * Every refusal is an [IngestException] with `CBM-E002` and the check in [IngestException.detail].
 */
public object LibraryIngest {
    private const val MANIFEST = "AndroidManifest.xml"
    private const val CLASSES_JAR = "classes.jar"
    private val LIB_JAR = Regex("^libs/[^/]+\\.(?i:jar)$")

    /** Build-time JARs of an AAR, not part of the library's code. */
    private val TOOL_JARS = setOf("lint.jar", "api.jar")
    private val CLASS_MAGIC = byteArrayOf(0xCA.toByte(), 0xFE.toByte(), 0xBA.toByte(), 0xBE.toByte())

    public const val NESTED_JAR: String = "LIB-NESTED-JAR"
    public const val NESTED_JAR_NOTE: String = "JAR files inside the library were not opened"
    public const val NOT_A_CLASS: String = "LIB-NOT-A-CLASS"

    /** The open archives and what is in them; closing it closes every archive. */
    public class Opened(
        public val type: LibraryType,
        /** The input ("") first, then `classes.jar` and the `libs` jars by name. */
        public val containers: List<ContainerRef>,
        /** Never empty; in container order, then by name. CRC not checked; reading the class checks it. */
        public val classes: List<LibraryClass>,
        /** `module-info.class` and `META-INF/versions/` class files that are not listed. */
        public val skippedClasses: Int,
        public val signals: List<CoverageSignal>,
        /** One per limit that kept something out; each makes a scan partial. */
        public val diagnostics: List<AnalyzerDiagnostic>,
    ) : AutoCloseable {
        override fun close() {
            containers.forEach { it.archive.close() }
        }
    }

    /** [spillDir] takes nested jars over 64 MB (§4.6). */
    public fun open(path: Path, limits: Limits, objectLimits: ObjectLimits, spillDir: Path): Opened {
        if (!Files.isRegularFile(path) || !Files.isReadable(path)) throw IngestException(IngestCodes.MISSING, "INPUT-MISSING", "cannot read the input")
        return open(FileSource(path), limits, objectLimits, spillDir)
    }

    internal fun open(source: ByteSource, limits: Limits, objectLimits: ObjectLimits, spillDir: Path): Opened {
        val archives = mutableListOf<ZipArchive>()
        try {
            return Reader(limits, objectLimits, spillDir, archives).read(source)
        } catch (t: Throwable) {
            archives.forEach { it.close() }
            throw when (t) {
                // The zip reader words its refusals for apps; a library gets the same check name with its own words.
                is IngestException -> refusal(t.detail)
                is ZipEntryCorruptException -> refusal(t.code)
                else -> t
            }
        }
    }

    private fun refusal(detail: String): IngestException {
        val message = when {
            detail == "LIB-NO-CLASSES" || detail == "LIB-AAR-NO-CLASSES-JAR" -> "this library has no class files that can be scanned"
            detail == "LIB-WEB-ARCHIVE" || detail == "LIB-BOOT-ARCHIVE" -> "this is a server application archive, not a library"
            detail.startsWith("LIMIT-") -> "this library file is over a scan limit"
            else -> "this library file cannot be read safely"
        }
        return IngestException(IngestCodes.AAR_JAR, detail, message)
    }

    private class Reader(
        private val limits: Limits,
        private val objectLimits: ObjectLimits,
        private val spillDir: Path,
        private val archives: MutableList<ZipArchive>,
    ) {
        private val signals = mutableListOf<CoverageSignal>()
        private val limitHits = sortedMapOf<String, MutableSet<String>>()
        private val classes = mutableListOf<LibraryClass>()
        private val classNames = HashSet<String>()
        private var skippedClasses = 0

        fun read(source: ByteSource): Opened {
            val top = ZipArchive.open(source, limits, java.util.concurrent.atomic.AtomicLong(), "")
            archives += top
            if (top.entryLimitHit) throw refusal(IngestCodes.LIMIT_ENTRIES)
            val names = top.entries.map { it.name }
            if (names.any { it.startsWith("WEB-INF/") }) throw refusal("LIB-WEB-ARCHIVE")
            if (names.any { it.startsWith("BOOT-INF/") }) throw refusal("LIB-BOOT-ARCHIVE")
            val type = if (MANIFEST in names) LibraryType.AAR else LibraryType.JAR
            val jars = if (type == LibraryType.AAR) names.filter { it == CLASSES_JAR || LIB_JAR.matches(it) }.sorted() else emptyList()
            if (type == LibraryType.AAR && CLASSES_JAR !in jars) throw refusal("LIB-AAR-NO-CLASSES-JAR")

            val containers = mutableListOf(ContainerRef("", top, ""))
            review(top, "", jars.toSet() + MANIFEST)
            list(top, "", if (type == LibraryType.AAR) jars.toSet() + TOOL_JARS else emptySet())
            val opener = NestedOpener(limits, objectLimits, spillDir)
            for (jar in jars) {
                val entry = checkNotNull(top[jar])
                val inner = try {
                    opener.open(top, entry, 2, jar) ?: continue
                } catch (x: ZipLimitException) {
                    limit(x.code, jar)
                    continue
                }
                archives += inner
                if (inner.entryLimitHit) {
                    limit(IngestCodes.LIMIT_ENTRIES, jar)
                    continue
                }
                review(inner, "$jar!/", emptySet())
                list(inner, jar, emptySet())
                containers += ContainerRef(jar, inner, "")
            }
            opener.signals.forEach { s -> s.entries.forEach { limit(checkNotNull(s.detail), it) } }
            // Without its main jar an AAR would look scanned while the library's own code is missing.
            if (type == LibraryType.AAR && containers.none { it.id == CLASSES_JAR }) {
                throw refusal(limitHits.entries.first { CLASSES_JAR in it.value }.key)
            }
            // An empty list would become an empty CBOM.
            if (classes.isEmpty()) throw refusal(if (limitHits.isEmpty()) "LIB-NO-CLASSES" else limitHits.firstKey())

            val merged = signals.groupBy { it.code to it.detail }.map { (k, list) ->
                CoverageSignal(k.first, k.second, list.first().affects, list.flatMap { it.entries }.sortedDistinct())
            }.sortedDistinct(ModelOrder.signal)
            val diagnostics = limitHits.map { (code, files) -> AnalyzerDiagnostic("ingest", code, DiagnosticStatus.BUDGET_EXCEEDED, files.sorted()) }
            val order = compareBy<LibraryClass> { it.container }.thenBy { it.name }
            return Opened(type, containers, classes.sortedWith(order), skippedClasses, merged, diagnostics)
        }

        private fun limit(code: String, entry: String) {
            limitHits.getOrPut(code) { mutableSetOf() } += entry
            signal(IngestCodes.LIMIT_HIT, code, entry)
        }

        private fun signal(code: String, detail: String, entry: String?) {
            signals += CoverageSignal(code, detail, CoverageLevel.REDUCED, listOfNotNull(entry))
        }

        /** The table in the class comment. [needed] are the entries besides classes that will be read. */
        private fun review(z: ZipArchive, label: String, needed: Set<String>) {
            fun mustRead(name: String) = name in needed || name.endsWith(".class")
            if (z.unreadDirectory) throw refusal("ZIP-CD-COUNT")
            if (z.zip64Conflict || z.fullZip64Extra) throw refusal("ZIP-ZIP64-CONFLICT")
            if (z.anomalies.any { it.first == "ZIP-CD-GAP" }) throw refusal("ZIP-CD-GAP")
            for (p in z.problems) {
                val tolerated = p.detail == "ZIP-PREAMBLE" || (p.detail == "ZIP-DUPLICATE" && p.entry?.let(::mustRead) == false)
                if (!tolerated) throw refusal(p.detail)
                signal(IngestCodes.ANOMALOUS, p.detail, p.entry?.let { label + it } ?: label.removeSuffix("!/").ifEmpty { null })
            }
            z.anomalies.forEach { (d, entry) -> signal(IngestCodes.ANOMALOUS, d, entry?.let { label + it }) }
            for (e in z.entries) {
                if (!e.encrypted && e.supportedMethod) continue
                val detail = if (e.encrypted) "ZIP-ENCRYPTED-ENTRY" else "ZIP-UNKNOWN-METHOD"
                if (mustRead(e.name)) throw refusal(detail)
                signal(IngestCodes.ANOMALOUS, detail, label + e.name)
            }
        }

        /** Adds the class files of [z]; [expected] are its jars that are no signal (opened, or build tools). */
        private fun list(z: ZipArchive, container: String, expected: Set<String>) {
            for (e in z.entries) {
                val c = LibraryClass(container, e.name)
                if (e.name.endsWith(".jar", ignoreCase = true) && e.name !in expected) {
                    signals += CoverageSignal(NESTED_JAR, NESTED_JAR_NOTE, CoverageLevel.REDUCED, listOf(c.display))
                }
                if (!e.name.endsWith(".class")) continue
                if (e.name.startsWith("META-INF/versions/") || e.name.substringAfterLast('/') == "module-info.class") {
                    skippedClasses++
                    continue
                }
                val magic = try {
                    z.head(e, CLASS_MAGIC.size)
                } catch (x: ZipLimitException) {
                    limit(x.code, c.display)
                    continue
                }
                if (!magic.contentEquals(CLASS_MAGIC)) {
                    signal(IngestCodes.ANOMALOUS, NOT_A_CLASS, c.display)
                    continue
                }
                if (!classNames.add(e.name)) throw refusal("LIB-DUPLICATE-CLASS")
                classes += c
            }
        }
    }
}
