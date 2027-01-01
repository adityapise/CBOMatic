package dev.cbomatic.engine.ingest

import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.ListedEntry
import dev.cbomatic.api.Listing
import dev.cbomatic.api.boundedSize
import java.io.IOException
import java.io.InputStream

/**
 * One [ArtifactView] over a whole input (§4.6): the top-level archive (container ""), AAB modules (`base/`) and the
 * scanned splits of an `.apks` (`splits/base-master.apk`). Inner `.apk` entries of an `.apks` are shown as
 * containers, not as entries.
 */
public class ZipArtifactView(
    override val kind: InputKind,
    override val fileName: String,
    override val sha256: String,
    private val containerRefs: List<ContainerRef>,
    private val hidden: Set<String>,
    /** For [list]; one per view, so that its limits hold over all calls. */
    private val opener: NestedOpener? = null,
) : ArtifactView {
    /** Single-archive view (APK, tests). */
    public constructor(
        archive: ZipArchive, kind: InputKind, fileName: String, sha256: String, hidden: Set<String>, opener: NestedOpener? = null,
    ) : this(kind, fileName, sha256, listOf(ContainerRef("", archive, "")), hidden, opener)

    override val containers: List<String> = containerRefs.map { it.id }.sorted()

    private val modules = containerRefs.filter { it.prefix.isNotEmpty() }
    private val byId = containerRefs.associateBy { it.id }

    private val refs: List<EntryRef> = containerRefs.flatMap { c ->
        c.archive.entries.mapNotNull { r -> toRef(c, r) }
    }.filter { it.display !in hidden }.sortedWith(compareBy<EntryRef> { it.container }.thenBy { it.path })

    private fun toRef(c: ContainerRef, r: ZipEntryRecord): EntryRef? {
        val ref = { container: String, path: String -> EntryRef(container, path, r.uncompressedSize, r.compressedSize, r.method, r.crc32) }
        return when {
            c.prefix.isNotEmpty() -> if (r.name.startsWith(c.prefix)) ref(c.id, r.name.removePrefix(c.prefix)) else null
            c.id.isEmpty() && kind == InputKind.APKS && r.name.endsWith(".apk") -> null
            // An installed split set has no top-level archive of its own: "" stands for the set, every piece is a container.
            c.id.isEmpty() && kind == InputKind.SPLIT_SET -> null
            c.id.isEmpty() && modules.any { r.name.startsWith(it.prefix) } -> null
            else -> ref(c.id, r.name)
        }
    }

    override fun entries(): List<EntryRef> = refs

    override fun open(e: EntryRef): InputStream {
        val (z, r) = record(e)
        return z.open(r)
    }

    override fun bytes(e: EntryRef, max: Long): ByteArray {
        val (z, r) = record(e)
        return z.bytes(r, max)
    }

    override fun list(e: EntryRef): Listing? {
        val lister = opener ?: return null
        val (z, r) = record(e)
        val depth = if (e.container.isEmpty() || e.container.endsWith("/")) 2 else 3
        val archive = try {
            lister.open(z, r, depth, e.display)
        } catch (x: IngestException) {
            if (x.detail == "ZIP-EMPTY" && isEmptyZip(z, r)) return Listing(emptyList(), true)
            throw IOException(x.detail)
        } ?: throw IOException("over a limit")
        return archive.use {
            // A list with more records than it counts, more than the limit or a record left out is not the whole of it.
            val whole = !it.entryLimitHit && !it.unreadDirectory && it.problems.all { p -> p.detail in NO_RECORD_LOST }
            Listing(it.entries.map { entry -> ListedEntry(entry.name, boundedSize(entry.uncompressedSize, entry.compressedSize)) }, whole)
        }
    }

    /** The end record alone, with or without a comment: a ZIP that holds nothing, which [ZipArchive] refuses. */
    private fun isEmptyZip(z: ZipArchive, r: ZipEntryRecord): Boolean {
        if (r.uncompressedSize !in END_RECORD..END_RECORD + MAX_COMMENT) return false
        val b = z.bytes(r, END_RECORD + MAX_COMMENT)
        // Signature, then disk numbers, counts, directory size and offset all zero; the comment ends the file.
        val comment = (b[20].toInt() and 0xff) or ((b[21].toInt() and 0xff) shl 8)
        return b.copyOf(4).contentEquals(byteArrayOf(0x50, 0x4b, 5, 6)) && (4 until 20).all { b[it].toInt() == 0 } &&
            b.size.toLong() == END_RECORD + comment
    }

    /** Raw bytes exist for the top-level archive and for inner APKs; not for AAB module folders (prefix set) nor a split set's "". */
    override fun rawSize(container: String): Long? = raw(container)?.archive?.fileLength

    override fun readRaw(container: String, offset: Long, dst: ByteArray, off: Int, len: Int): Int {
        val c = raw(container)
        require(c != null) { "no raw bytes" }
        return c.archive.readRaw(offset, dst, off, len)
    }

    private fun raw(container: String): ContainerRef? =
        byId[container]?.takeIf { it.prefix.isEmpty() && !(kind == InputKind.SPLIT_SET && container.isEmpty()) }

    private fun record(e: EntryRef): Pair<ZipArchive, ZipEntryRecord> {
        val c = byId[e.container]
        require(c != null && e.display !in hidden) { "unknown entry" }
        val r = c.archive[c.prefix + e.path] ?: throw NoSuchElementException("unknown entry")
        return c.archive to r
    }

    private companion object {
        const val END_RECORD = 22L
        const val MAX_COMMENT = 0xffffL
        /** ZIP problems after which the list still names every record (a second record of a name adds no name). */
        val NO_RECORD_LOST = setOf("ZIP-PREAMBLE", "ZIP-TRAILING-BYTES", "ZIP-DUPLICATE", "ZIP-ZIP64-MISSING")
    }
}
