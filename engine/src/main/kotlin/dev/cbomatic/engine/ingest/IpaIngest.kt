package dev.cbomatic.engine.ingest

import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.Limits
import dev.cbomatic.api.ModelOrder
import dev.cbomatic.api.ModelOrder.sortedDistinct
import java.nio.file.Files
import java.nio.file.Path
import java.text.Normalizer
import java.util.SortedSet
import java.util.TreeSet
import java.util.concurrent.atomic.AtomicLong

public enum class IpaContainerType { APP, EXTENSION, FRAMEWORK }

/**
 * A folder of the archive with its own files: those below [id] that are in no inner container. [id] ends in `/`, so no
 * copy of the archive is needed. [files] are full entry names; links and the never-opened files are not listed.
 *
 * Owner hints for later analyzers (rule R01b): main programs of the app and its extensions: no hint, except
 * `LibraryFound`; every other program, also loose `Frameworks/x.dylib` files: `NativeFile`.
 */
public data class IpaContainer(val id: String, val type: IpaContainerType, val files: List<String>)

/** A Mach-O or universal file, found by its first bytes: [name] is the full entry name, [container] an id. */
public data class IpaProgram(val container: String, val name: String)

/**
 * Safe reading of an IPA (I03a): one app, its extensions and frameworks, and their program files. Nothing is parsed,
 * run or written to disk. `Ingest.open` still refuses an IPA; this reader is wired in by I03i.
 *
 * Android's install rules do not apply, so each zip code is decided on its own. Refused means that another reader of
 * the file (the installer, `unzip`, a reader that walks the local headers) could see other files than this one.
 *
 * | Code | Outcome | Reason |
 * |---|---|---|
 * | `ZIP-DUPLICATE` | refused | readers differ on which entry wins |
 * | `ZIP-NAME-DOTDOT`, `-ABSOLUTE`, `-BACKSLASH` | refused | another reader puts the file at another path |
 * | `ZIP-UNICODE-PATH` | refused | a reader of the extra field 0x7075 sees another name |
 * | `ZIP-NAME-ENCODING`, `-NAME-MISMATCH` | refused | the entry has another name for another reader |
 * | `ZIP-LOCAL-HEADER`, `-LOCAL-MISMATCH`, `-LOCAL-OFFSET`, `-DATA-BOUNDS` | refused | local and central records differ |
 * | `ZIP-OVERLAP` | refused | entries share bytes |
 * | `ZIP-LOCAL-GAP` (also a preamble) | refused | a reader of local headers sees an entry that is not listed |
 * | `ZIP-TRAILING-BYTES`, `-CD-GAP`, `-CD-COUNT` | refused | another reader can take another directory |
 * | `ZIP-ZIP64-CONFLICT`, `-ZIP64-EXTRA`, `-ZIP64-MISSING` | refused | readers differ on sizes and offsets |
 * | `ZIP-ENCRYPTED-ENTRY`, `-UNKNOWN-METHOD` of a file in a container | refused | it must be read |
 * | the same of another file | `ANOMALOUS-INPUT` | it is not read |
 * | `ZIP-DD-FLAG-MISMATCH` | `ANOMALOUS-INPUT` | the central directory still names every file |
 * | codes that the zip reader throws (`ZIP-NO-EOCD`, `-EMPTY`, `-CD-BOUNDS`, ...) | refused | nothing can be read |
 *
 * A CRC or data-descriptor error in a file that is read here is refused too. Every refusal is an [IngestException] with
 * `CBM-E001` and the check in [IngestException.detail].
 */
public object IpaIngest {
    /** Folders (and top-level programs) that were not scanned; REDUCED if code in them was not read. */
    public const val NOT_SCANNED: String = "IPA-NOT-SCANNED"

    /** Symbolic links: never followed, hidden from the view. */
    public const val LINK: String = "IPA-LINK"

    /** An `SC_Info` folder. The proof of encryption is `cryptid`, which the Mach-O reader gives. */
    public const val APP_STORE: String = "IPA-APP-STORE"

    /** A never-opened file name outside the top of the archive, of the app and of its extensions. */
    public const val NOT_OPENED: String = "IPA-NOT-OPENED"
    public const val APP_STORE_NOTE: String = "looks like an App Store file; scan your own build"
    public const val CASE_NAMES: String = "IPA-CASE-NAMES"
    public const val NESTED_EXTENSION: String = "IPA-NESTED-EXTENSION"

    /** A name with more folders than this is refused; it bounds the name checks. Real apps use fewer than 20. */
    private const val MAX_SEGMENTS = 64

    /** At most this many names in a signal's text (all are in `entries`). */
    private const val SHOWN = 10
    private const val INFO_PLIST = "Info.plist"

    /** Files with the buyer's account or device numbers: never opened, whatever folder they are in. */
    private val NEVER_OPENED = setOf("itunesmetadata.plist", "embedded.mobileprovision")

    /** Top-level folders of an Xcode export that hold no code of the app. */
    private val NO_APP_CODE = setOf("SwiftSupport", "Symbols", "WatchKitSupport2")

    /** Folders of the app with further apps, which this version does not read. */
    private val OTHER_APPS = setOf("Watch", "AppClips")

    private val REFUSED_ANOMALIES = setOf("ZIP-NAME-DOTDOT", "ZIP-NAME-ABSOLUTE", "ZIP-NAME-BACKSLASH", "ZIP-OVERLAP", "ZIP-CD-GAP")

    /** The open archive and what is in it; closing it closes the archive. */
    public class Opened(
        public val archive: ZipArchive,
        /** The app first, then by id. */
        public val containers: List<IpaContainer>,
        /** Sorted by name. */
        public val programs: List<IpaProgram>,
        /** Entry names that no view may show: links and the never-opened files. */
        public val hidden: SortedSet<String>,
        public val signals: List<CoverageSignal>,
        /** One per limit that kept something out; each makes a scan partial. */
        public val diagnostics: List<AnalyzerDiagnostic>,
    ) : AutoCloseable {
        override fun close() {
            archive.close()
        }
    }

    public fun open(path: Path, limits: Limits): Opened {
        if (!Files.isRegularFile(path) || !Files.isReadable(path)) throw IngestException(IngestCodes.MISSING, "INPUT-MISSING", "cannot read the input")
        return open(FileSource(path), limits)
    }

    internal fun open(source: ByteSource, limits: Limits): Opened {
        var archive: ZipArchive? = null
        try {
            val z = ZipArchive.open(source, limits, AtomicLong(), "")
            archive = z
            return Reader(z, limits).read()
        } catch (t: Throwable) {
            archive?.close()
            throw when (t) {
                // The zip reader words its refusals for Android apps.
                is IngestException -> refusal(t.detail)
                is ZipEntryCorruptException -> refusal(t.code)
                else -> t
            }
        }
    }

    private fun refusal(detail: String) = IngestException(IngestCodes.IPA, detail, "the iOS app cannot be read safely")

    private fun fileName(name: String) = name.substringAfterLast('/')

    private class Reader(private val z: ZipArchive, private val limits: Limits) {
        private val signals = mutableListOf<CoverageSignal>()
        private val anomalies = sortedMapOf<String, TreeSet<String>>()
        private val limitHits = sortedMapOf<String, TreeSet<String>>()
        private val hidden = TreeSet<String>()
        private val programs = mutableListOf<IpaProgram>()
        private val notScanned = TreeSet<String>()
        private var unreadCode = false

        fun read(): Opened {
            if (z.entryLimitHit) throw refusal(IngestCodes.LIMIT_ENTRIES)
            checkZip()
            checkNames()
            val app = theApp()
            val containers = containers(app)
            checkLinks(containers.keys)
            val plist = z["$app$INFO_PLIST"]
            if (plist == null || isLink(plist)) throw refusal("IPA-NO-INFO-PLIST")

            val files = containers.keys.associateWith { mutableListOf<String>() }
            val links = TreeSet<String>()
            var appStore = false
            val usual = containers.filterValues { it != IpaContainerType.FRAMEWORK }.keys + ""
            val notOpened = TreeSet<String>()
            for (e in z.entries) {
                val segments = e.name.split('/')
                if ("SC_Info" in segments.dropLast(1)) appStore = true
                val skipped = skippedRoot(e.name, app)
                if (skipped != null) notScanned += skipped
                if (e.name.endsWith('/')) continue
                if (isLink(e)) {
                    // Another reader takes the mode from other hosts as nothing and writes the bytes as a file.
                    if (e.madeByHost !in UNIX_HOSTS) throw refusal("IPA-LINK-HOST")
                    if (fileName(e.name).lowercase() !in NEVER_OPENED && isProgram(e)) throw refusal("IPA-LINK-PROGRAM")
                    links += e.name
                    hidden += e.name
                } else if (fileName(e.name).lowercase() in NEVER_OPENED) {
                    hidden += e.name
                    if (e.name.dropLast(fileName(e.name).length) !in usual) notOpened += e.name
                } else if (skipped == null && e.name.startsWith(app)) {
                    val container = containerOf(e.name, app, containers.keys)
                    if (e.encrypted) throw refusal("ZIP-ENCRYPTED-ENTRY")
                    if (!e.supportedMethod) throw refusal("ZIP-UNKNOWN-METHOD")
                    files.getValue(container) += e.name
                    // Only what this scan reads: another file is the business of the reader that opens it.
                    val program = isProgram(e)
                    val read = program || e.name == "$container$INFO_PLIST"
                    if (!(read && overLimit(e)) && program) programs += IpaProgram(container, e.name)
                } else {
                    outside(e, skipped)
                }
            }

            if (notOpened.isNotEmpty()) {
                signals += CoverageSignal(
                    NOT_OPENED, "files that are never opened lie in unusual folders", CoverageLevel.REDUCED, notOpened.toList().sortedDistinct(),
                )
            }
            if (appStore) signals += CoverageSignal(APP_STORE, APP_STORE_NOTE, null, emptyList())
            if (links.isNotEmpty()) signals += CoverageSignal(LINK, "links were not followed", CoverageLevel.REDUCED, links.toList().sortedDistinct())
            if (notScanned.isNotEmpty()) {
                val more = if (notScanned.size > SHOWN) " and ${notScanned.size - SHOWN} more" else ""
                signals += CoverageSignal(
                    NOT_SCANNED, "not scanned: ${notScanned.take(SHOWN).joinToString(", ")}$more",
                    if (unreadCode) CoverageLevel.REDUCED else null, notScanned.toList().sortedDistinct(),
                )
            }
            anomalies.forEach { (detail, entries) ->
                signals += CoverageSignal(IngestCodes.ANOMALOUS, detail, CoverageLevel.REDUCED, entries.toList().sortedDistinct())
            }
            limitHits.forEach { (code, entries) ->
                signals += CoverageSignal(IngestCodes.LIMIT_HIT, code, CoverageLevel.REDUCED, entries.toList().sortedDistinct())
            }
            val diagnostics = limitHits.map { (code, names) -> AnalyzerDiagnostic("ingest", code, DiagnosticStatus.BUDGET_EXCEEDED, names.toList()) }
            val list = containers.map { (id, type) -> IpaContainer(id, type, files.getValue(id).sorted()) }
                .sortedWith(compareBy<IpaContainer> { it.type != IpaContainerType.APP }.thenBy { it.id })
            return Opened(z, list, programs.sortedBy { it.name }, hidden, signals.sortedDistinct(ModelOrder.signal), diagnostics)
        }

        /** A file that is not scanned: does it hold code? A file beside the folders is only named when it is a program. */
        private fun outside(e: ZipEntryRecord, skipped: String?) {
            val unreadable = e.encrypted || !e.supportedMethod
            if (unreadable) anomaly(if (e.encrypted) "ZIP-ENCRYPTED-ENTRY" else "ZIP-UNKNOWN-METHOD", e.name)
            if (skipped in NO_APP_CODE) return
            if (unreadable) {
                unreadCode = true
            } else if (isProgram(e)) {
                unreadCode = true
                if (skipped == null) notScanned += e.name
            }
        }

        private fun anomaly(detail: String, entry: String?) {
            val entries = anomalies.getOrPut(detail) { TreeSet() }
            if (entry != null) entries += entry
        }

        /** The table in the class comment, without the per-file rows. */
        private fun checkZip() {
            if (z.unreadDirectory) throw refusal("ZIP-CD-COUNT")
            if (z.zip64Conflict || z.fullZip64Extra) throw refusal("ZIP-ZIP64-CONFLICT")
            // A preamble is one case of a first local header that is not listed.
            z.problems.firstOrNull { it.detail != "ZIP-PREAMBLE" }?.let { throw refusal(it.detail) }
            for ((detail, entry) in z.anomalies) {
                if (detail in REFUSED_ANOMALIES) throw refusal(detail)
                anomaly(detail, entry)
            }
            z.localDifference()?.let { throw refusal(it) }
        }

        /** One folder or file of the name tree; [name] is the first spelling seen. */
        private class Node(val name: String) {
            val children = HashMap<String, Node>()
        }

        /** Refuses names that another reader reads differently; signals names that differ only in case. */
        private fun checkNames() {
            val root = Node("")
            for (e in z.entries) {
                // A folder is never read, so it must hold nothing (an empty deflate stream is two bytes).
                if (e.name.endsWith('/') && (e.uncompressedSize > 0 || e.compressedSize > 2 || isLink(e))) throw refusal("IPA-FOLDER-ENTRY")
                val segments = e.name.removeSuffix("/").split('/', limit = MAX_SEGMENTS + 1)
                if (segments.size > MAX_SEGMENTS) throw refusal("IPA-NAME-DEPTH")
                // `a//b` and `a/./b` are `a/b` to a file system.
                if (segments.any { it.isEmpty() || it == "." }) throw refusal("IPA-NAME-SEGMENT")
                var node = root
                var end = -1
                var reported = false
                for (s in segments) {
                    end += s.length + 1
                    val key = Normalizer.normalize(s, Normalizer.Form.NFC).uppercase().lowercase()
                    val child = node.children.getOrPut(key) { Node(s) }
                    // One prefix for each entry: all of them would be quadratic in the name's length.
                    if (child.name != s && !reported) {
                        anomaly(CASE_NAMES, e.name.substring(0, end))
                        reported = true
                    }
                    node = child
                }
            }
            val names = TreeSet<String>()
            z.entries.forEach { names += it.name }
            for (e in z.entries) {
                if (e.name.endsWith('/')) continue
                val below = "${e.name}/"
                if (names.ceiling(below)?.startsWith(below) == true) throw refusal("IPA-DIRECTORY-CONFLICT")
            }
        }

        /** The one `Payload/<name>.app/`. */
        private fun theApp(): String {
            val apps = TreeSet<String>()
            for (e in z.entries) {
                val s = e.name.split('/', limit = 3)
                if (s.size == 3 && s[0] == "Payload" && s[1].endsWith(".app")) apps += "Payload/${s[1]}/"
            }
            if (apps.isEmpty()) throw refusal("IPA-NO-APP")
            if (apps.size > 1) throw refusal("IPA-TWO-APPS")
            return apps.first()
        }

        /** The app, the `.appex` folders in its `PlugIns` and `Extensions`, and the `Frameworks` of each of those. */
        private fun containers(app: String): Map<String, IpaContainerType> {
            val out = LinkedHashMap<String, IpaContainerType>()
            out[app] = IpaContainerType.APP
            for (e in z.entries) {
                if (!e.name.startsWith(app)) continue
                val s = e.name.removePrefix(app).split('/')
                val extension = s.size > 2 && (s[0] == "PlugIns" || s[0] == "Extensions") && s[1].endsWith(".appex")
                val base = if (extension) "$app${s[0]}/${s[1]}/" else app
                if (extension) out[base] = IpaContainerType.EXTENSION
                val rest = if (extension) s.drop(2) else s
                if (rest.size > 2 && rest[0] == "Frameworks" && rest[1].endsWith(".framework")) {
                    out["$base${rest[0]}/${rest[1]}/"] = IpaContainerType.FRAMEWORK
                }
                // An extension below an extension is not installed by iOS: its files stay in the outer one.
                if (extension) {
                    val inner = rest.indexOfFirst { it.endsWith(".appex") }
                    if (inner >= 0 && inner < rest.size - 1) anomaly(NESTED_EXTENSION, base + rest.take(inner + 1).joinToString("/"))
                }
            }
            return out
        }

        /** The innermost container of [name], which is below [app]. */
        private fun containerOf(name: String, app: String, containers: Set<String>): String {
            var found = app
            var at = app.length
            // A container is at most four folders below the app: `PlugIns/X.appex/Frameworks/Y.framework/`.
            repeat(4) {
                at = name.indexOf('/', at) + 1
                if (at == 0) return found
                val prefix = name.substring(0, at)
                if (prefix in containers) found = prefix
            }
            return found
        }

        /**
         * A link where the property list or the program of a container belongs is refused. The program is taken to have
         * the folder's name; `CFBundleExecutable` is matched later, by a reader that can read property lists.
         */
        private fun checkLinks(containers: Set<String>) {
            val programNames = containers.mapTo(HashSet()) { (it + fileName(it.removeSuffix("/")).substringBeforeLast('.')).lowercase() }
            val plists = containers.mapTo(HashSet()) { "$it$INFO_PLIST".lowercase() }
            for (e in z.entries) {
                if (!isLink(e)) continue
                val name = e.name.lowercase()
                if (name in plists) throw refusal("IPA-LINK-INFO-PLIST")
                if (name in programNames) throw refusal("IPA-LINK-PROGRAM")
            }
        }

        private fun isLink(e: ZipEntryRecord) = e.unixMode and FILE_TYPE == SYMBOLIC_LINK

        /** The folder that keeps [name] out of the scan; null if it is in the app or is a file that lies in no folder. */
        private fun skippedRoot(name: String, app: String): String? {
            if (name.startsWith(app)) {
                val s = name.removePrefix(app).split('/', limit = 2)
                return if (s.size == 2 && s[0] in OTHER_APPS) app + s[0] else null
            }
            val s = name.split('/', limit = 3)
            return when {
                s.size == 1 -> null
                s[0] != "Payload" -> s[0]
                s.size == 3 -> "Payload/${s[1]}"
                else -> null
            }
        }

        /** Declared sizes: a stream never gives more than declared, so these bound what a reader of [e] meets. */
        private fun overLimit(e: ZipEntryRecord): Boolean {
            val code = when {
                e.uncompressedSize > limits.maxEntryBytes -> "LIMIT-ENTRY"
                e.uncompressedSize > RATIO_MIN_BYTES &&
                    e.uncompressedSize > limits.maxCompressionRatio.toLong() * maxOf(e.compressedSize, 1L) -> "LIMIT-RATIO"
                else -> return false
            }
            limit(code, e.name)
            return true
        }

        private fun limit(code: String, entry: String) {
            limitHits.getOrPut(code) { TreeSet() } += entry
        }

        /** Mach-O of either byte order, or universal. */
        private fun isProgram(e: ZipEntryRecord): Boolean {
            if (e.uncompressedSize < MAGIC) return false
            val head = try {
                z.head(e, MAGIC + MAGIC)
            } catch (x: ZipLimitException) {
                limit(x.code, e.name)
                return false
            }
            if (head.size < MAGIC) return false
            fun word(at: Int) = (at until at + MAGIC).fold(0) { n, i -> n shl 8 or (head[i].toInt() and 0xFF) }
            return when (word(0)) {
                in THIN, FAT_64 -> true
                // A Java class starts the same way; its next four bytes are the version, and the first major one is 45.
                FAT -> head.size == MAGIC + MAGIC && word(MAGIC) and 0xFFFF < JAVA_MAJOR
                else -> false
            }
        }
    }

    private val UNIX_HOSTS = setOf(3, 19)
    private const val FILE_TYPE = 0xF000
    private const val SYMBOLIC_LINK = 0xA000
    private const val RATIO_MIN_BYTES = 1L shl 20
    private const val MAGIC = 4
    private const val JAVA_MAJOR = 45
    private val FAT = 0xcafebabe.toInt()
    private val FAT_64 = 0xcafebabf.toInt()
    private val THIN = setOf(0xfeedface.toInt(), 0xfeedfacf.toInt(), 0xcefaedfe.toInt(), 0xcffaedfe.toInt())
}
