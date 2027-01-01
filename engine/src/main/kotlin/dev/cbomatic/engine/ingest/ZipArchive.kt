package dev.cbomatic.engine.ingest

import dev.cbomatic.api.Limits
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.CRC32
import java.util.zip.DataFormatException
import java.util.zip.Inflater

/** One central-directory entry after all header checks (A.19). */
public data class ZipEntryRecord(
    val name: String,
    val method: Int,
    val flags: Int,
    val crc32: Long,
    val compressedSize: Long,
    val uncompressedSize: Long,
    val localOffset: Long,
    val dataOffset: Long,
    /** Local header has bit 3 set: a data descriptor follows the data. */
    val localDataDescriptor: Boolean,
    /** The upper half of the external attributes, where Unix writers keep the file mode; meaningful only for hosts 3 and 19. */
    val unixMode: Int = 0,
    /** The host byte of "version made by": 3 Unix, 19 macOS. */
    val madeByHost: Int = 0,
) {
    val encrypted: Boolean get() = flags and FLAG_ENCRYPTED != 0
    val supportedMethod: Boolean get() = method == STORED || method == DEFLATED

    internal companion object {
        const val STORED = 0
        const val DEFLATED = 8
        const val FLAG_ENCRYPTED = 0x1
        const val FLAG_DATA_DESCRIPTOR = 0x8
    }
}

/** A check that Android's libziparchive would fail (A.19, M0-07); [fatal] ones stop parsing even with `--force-anomalous`. */
public data class ZipProblem(val detail: String, val entry: String?, val fatal: Boolean = false)

/**
 * Random-access zip reader over the central directory, the view Android uses (§4.6, A.19). Header values are
 * checked against the file length before use; no entry name ever becomes a file path; only stored and deflate
 * are read; limits count bytes actually inflated (§4.7).
 */
public class ZipArchive private constructor(
    private val channel: ByteSource,
    public val fileLength: Long,
    public val entries: List<ZipEntryRecord>,
    /** libziparchive failures, in check order; [IngestException] is raised by the caller unless forced. */
    public val problems: List<ZipProblem>,
    /** Stricter-than-Android anomalies: `ANOMALOUS-INPUT` signal details with the entry. */
    public val anomalies: List<Pair<String, String?>>,
    /** The EOCD declared more entries than `--max-entries`; [entries] is empty. */
    public val entryLimitHit: Boolean,
    private val limits: Limits,
    /** Bytes inflated so far; shared by an archive and every archive nested in it (§4.7). */
    private val inflatedTotal: AtomicLong,
    /** Prefix for entry names in errors, e.g. `splits/base-master.apk!/`. */
    private val label: String,
    /** The central directory goes on after the records the EOCD counts: a reader that walks it sees more entries. */
    public val unreadDirectory: Boolean = false,
    /**
     * A ZIP64 value was followed, as Android does, although the classic field beside it is not saturated and differs:
     * in the end record, or in a directory entry with a full 24-byte extra field. A reader that keeps the classic
     * field (Java, older Android) reads other bytes.
     */
    public val zip64Conflict: Boolean = false,
    /**
     * A directory entry has a full 24-byte ZIP64 extra field although not all three values are saturated. Java reads
     * such a field in order, Android as a whole, so the two can take different local headers. Go writes these validly.
     */
    public val fullZip64Extra: Boolean = false,
    private val centralOffset: Long = 0,
) : AutoCloseable {
    private val byName: Map<String, ZipEntryRecord> = entries.associateBy { it.name }

    public operator fun get(name: String): ZipEntryRecord? = byName[name]

    /** Entries whose wrong CRC [open] lets pass, see [acceptWrongCrc]. Filled while ingesting, before any worker reads. */
    private val wrongCrcAccepted = mutableSetOf<String>()

    /**
     * For a DEX that ART loads: it does not check the CRC (C10). True if [e] reads whole within the limits and only its
     * CRC is wrong; from then on [open] reads it to the end. The check adds its bytes to [checked], not to [totalInflated].
     */
    internal fun acceptWrongCrc(e: ZipEntryRecord, checked: AtomicLong): Boolean {
        val wrong = try {
            open(e, checked).use { it.transferTo(OutputStream.nullOutputStream()) }
            false
        } catch (x: ZipEntryCorruptException) {
            x.code == "ZIP-CRC-MISMATCH"
        } catch (_: ZipLimitException) {
            false
        }
        if (wrong) wrongCrcAccepted += e.name
        return wrong
    }

    /**
     * For a reader that must see what a reader of local headers sees (IPA): the check that fails, or null. The first
     * local header is at offset 0, no local header lies between the listed records, and each one names the same method
     * and encryption as the directory. With a data descriptor, the local compressed size is 0 or the directory's, and
     * the data hides no entry. Only for an archive without [problems] and without overlapping entries.
     */
    internal fun localDifference(): String? {
        val ordered = entries.sortedBy { it.localOffset }
        if (ordered.firstOrNull()?.localOffset != 0L) return "ZIP-LOCAL-GAP"
        val header = ByteBuffer.allocate(LFH_HEADER).order(ByteOrder.LITTLE_ENDIAN)
        // What the checks of entry data inflate, apart from the scan's own total.
        val checked = AtomicLong()
        for ((i, e) in ordered.withIndex()) {
            header.clear()
            readFully(channel, header, e.localOffset)
            val flags = header.getShort(6).toInt()
            if (header.getShort(8).toInt() and MASK16 != e.method || (flags and ZipEntryRecord.FLAG_ENCRYPTED != 0) != e.encrypted) {
                return "ZIP-LOCAL-MISMATCH"
            }
            val next = ordered.getOrNull(i + 1)?.localOffset ?: centralOffset
            if (hasLocalHeader(e.dataOffset + e.compressedSize, next)) return "ZIP-LOCAL-GAP"
            if (e.localDataDescriptor) {
                val size = localCompressedSize(header, e)
                if (size != 0L && size != e.compressedSize) return "ZIP-LOCAL-MISMATCH"
                hiddenInData(e, checked)?.let { return it }
            }
        }
        return unicodePathDifference()
    }

    /** Some readers take the name from the Info-ZIP Unicode path field (0x7075), in either record. */
    private fun unicodePathDifference(): String? {
        var central = centralOffset
        for (e in entries) {
            val name = e.name.toByteArray(Charsets.UTF_8)
            val header = ByteBuffer.allocate(CD_HEADER).order(ByteOrder.LITTLE_ENDIAN)
            readFully(channel, header, central)
            val nameLength = header.getShort(28).toInt() and MASK16
            val extraLength = header.getShort(30).toInt() and MASK16
            val local = ByteBuffer.allocate(LFH_HEADER).order(ByteOrder.LITTLE_ENDIAN)
            readFully(channel, local, e.localOffset)
            val localName = local.getShort(26).toInt() and MASK16
            val localExtra = local.getShort(28).toInt() and MASK16
            if (otherUnicodePath(central + CD_HEADER + nameLength, extraLength, name) ||
                otherUnicodePath(e.localOffset + LFH_HEADER + localName, localExtra, name)
            ) {
                return "ZIP-UNICODE-PATH"
            }
            central += CD_HEADER + nameLength + extraLength + (header.getShort(32).toInt() and MASK16)
        }
        return null
    }

    /** True if the extra fields at [at] have a Unicode path that is not [name], or one that cannot be read. */
    private fun otherUnicodePath(at: Long, length: Int, name: ByteArray): Boolean {
        val extra = ByteBuffer.allocate(length).order(ByteOrder.LITTLE_ENDIAN)
        readFully(channel, extra, at)
        extra.flip()
        while (extra.remaining() >= 4) {
            val id = extra.short.toInt() and MASK16
            val size = extra.short.toInt() and MASK16
            if (size > extra.remaining()) return id == UNICODE_PATH
            val field = ByteArray(size).also { extra.get(it) }
            // Version (1 byte) and CRC-32 of the header name (4 bytes) come before the path.
            if (id == UNICODE_PATH && (size < 5 || !field.copyOfRange(5, size).contentEquals(name))) return true
        }
        return false
    }

    /** The compressed size that the local [header] of [e] names, after ZIP64. */
    private fun localCompressedSize(header: ByteBuffer, e: ZipEntryRecord): Long? {
        val size = header.getInt(18).toLong() and MASK32
        if (size != MASK32) return size
        val extra = ByteArray(header.getShort(28).toInt() and MASK16)
        readFully(channel, ByteBuffer.wrap(extra), e.localOffset + LFH_HEADER + (header.getShort(26).toInt() and MASK16))
        return zip64Values(extra, true, true, false)?.get(1)
    }

    /**
     * A reader of local headers finds the end of an entry with a data descriptor by itself. If the data of [e] has
     * the signature of a local header, it must be part of one deflate stream that ends where the data ends: then it is
     * there by chance. Each entry is inflated at most once, within the entry and total limits.
     */
    private fun hiddenInData(e: ZipEntryRecord, checked: AtomicLong): String? {
        val end = e.dataOffset + e.compressedSize
        // Three bytes more, for a signature that starts in the data and ends behind it.
        if (!hasLocalHeader(e.dataOffset, minOf(end + Int.SIZE_BYTES - 1, centralOffset))) return null
        if (e.method != ZipEntryRecord.DEFLATED || e.encrypted) return "ZIP-LOCAL-GAP"
        val inflater = Inflater(true)
        try {
            val input = ByteArray(BUF)
            val output = ByteArray(BUF)
            var at = e.dataOffset
            var produced = 0L
            while (!inflater.finished()) {
                if (inflater.needsInput()) {
                    if (at >= end) return "ZIP-INFLATE-ERROR"
                    val n = minOf(end - at, BUF.toLong()).toInt()
                    readFully(channel, ByteBuffer.wrap(input, 0, n), at)
                    inflater.setInput(input, 0, n)
                    at += n
                }
                val n = inflater.inflate(output)
                if (inflater.needsDictionary()) return "ZIP-INFLATE-ERROR"
                produced += n
                if (produced > e.uncompressedSize) return "ZIP-SIZE-MISMATCH"
                if (produced > limits.maxEntryBytes) return "LIMIT-ENTRY"
                if (checked.addAndGet(n.toLong()) > limits.maxInflatedBytes) return "LIMIT-INFLATED"
            }
            return if (inflater.bytesRead < e.compressedSize) "ZIP-LOCAL-GAP" else null
        } catch (_: DataFormatException) {
            return "ZIP-INFLATE-ERROR"
        } finally {
            inflater.end()
        }
    }

    private fun hasLocalHeader(from: Long, to: Long): Boolean {
        var at = from
        while (to - at >= Int.SIZE_BYTES) {
            val chunk = ByteBuffer.allocate(minOf(to - at, BUF.toLong()).toInt()).order(ByteOrder.LITTLE_ENDIAN)
            readFully(channel, chunk, at)
            val last = chunk.capacity() - Int.SIZE_BYTES
            for (i in 0..last) {
                if (chunk.getInt(i).toLong() and MASK32 == LFH_SIG) return true
            }
            at += last + 1
        }
        return false
    }

    /** Bytes inflated so far by all streams of this archive. */
    public val totalInflated: Long get() = inflatedTotal.get()

    override fun close() {
        channel.close()
    }

    /**
     * Opens [e] as a bounded stream. Stops with [ZipLimitException] on the per-entry, per-DEX, total or ratio limit,
     * and with [ZipEntryCorruptException] on a CRC, size or data-descriptor mismatch at the end of the data.
     */
    public fun open(e: ZipEntryRecord): InputStream = open(e, inflatedTotal)

    private fun open(e: ZipEntryRecord, counter: AtomicLong): InputStream {
        if (e.encrypted) throw ZipEntryCorruptException("ZIP-ENCRYPTED-ENTRY", label + e.name)
        if (!e.supportedMethod) throw ZipEntryCorruptException("ZIP-UNKNOWN-METHOD", label + e.name)
        // Once the total is used up no further entry is started, so a bomb costs at most one buffer per worker more (§4.7).
        if (counter.get() > limits.maxInflatedBytes) throw ZipLimitException("LIMIT-INFLATED", label + e.name)
        if (e.localDataDescriptor) checkDescriptor(e)
        val src = channel.forStream()
        val raw = ChannelStream(src, e.dataOffset, e.compressedSize)
        val entryLimit = if (isDexName(e.name)) minOf(limits.maxEntryBytes, limits.maxDexBytes) else limits.maxEntryBytes
        val entryCode = if (isDexName(e.name) && limits.maxDexBytes < limits.maxEntryBytes) "LIMIT-DEX" else "LIMIT-ENTRY"
        return EntryStream(e, raw, entryLimit, entryCode, counter)
    }

    /** Reads all of [e] if its inflated size is at most [max]; else [ZipLimitException] `LIMIT-BYTES`. */
    public fun bytes(e: ZipEntryRecord, max: Long): ByteArray {
        if (e.uncompressedSize > max) throw ZipLimitException("LIMIT-BYTES", label + e.name)
        return open(e).use { s ->
            val out = ByteArrayOutputStream(e.uncompressedSize.toInt().coerceAtMost(BUF))
            val buf = ByteArray(BUF)
            var total = 0L
            while (true) {
                val n = s.read(buf)
                if (n < 0) break
                total += n
                if (total > max) throw ZipLimitException("LIMIT-BYTES", label + e.name)
                out.write(buf, 0, n)
            }
            out.toByteArray()
        }
    }

    /** First [n] bytes of [e] (input-type and Janus-style checks); fewer if the entry is shorter. */
    public fun head(e: ZipEntryRecord, n: Int): ByteArray = open(e).use { s -> s.readNBytes(n) }

    /** The shared inflation counter, for archives nested in this one. */
    public val inflationCounter: AtomicLong get() = inflatedTotal

    /**
     * Raw positional read of the file itself (APK Signing Block, §5.4): up to [len] bytes at [pos] into [dst] from
     * [off]; -1 at the end. Opens a stream view, so it also works on a spilled file after parsing.
     */
    public fun readRaw(pos: Long, dst: ByteArray, off: Int, len: Int): Int {
        if (pos < 0 || off < 0 || len < 0 || off + len > dst.size) throw IndexOutOfBoundsException("raw read")
        if (pos >= fileLength) return -1
        if (len == 0) return 0
        return channel.forStream().use { it.read(ByteBuffer.wrap(dst, off, minOf(len.toLong(), fileLength - pos).toInt()), pos) }
    }

    /** Reads the first [n] bytes of the file itself. */
    public fun fileHead(n: Int): ByteArray = ByteBuffer.allocate(minOf(n.toLong(), fileLength).toInt()).also { readFully(channel, it, 0) }.array()

    private fun checkDescriptor(e: ZipEntryRecord) {
        val at = e.dataOffset + e.compressedSize
        if (at + DD_MIN > fileLength) throw ZipEntryCorruptException("ZIP-DD-MISMATCH", label + e.name)
        val b = ByteBuffer.allocate(DD_MAX_CLASSIC).order(ByteOrder.LITTLE_ENDIAN)
        b.limit(minOf(DD_MAX_CLASSIC.toLong(), fileLength - at).toInt())
        readFully(channel, b, at)
        b.flip()
        if (b.getInt(0).toLong() and MASK32 == DD_SIG) b.position(4)
        if (b.remaining() < DD_MIN) throw ZipEntryCorruptException("ZIP-DD-MISMATCH", label + e.name)
        val crc = b.int.toLong() and MASK32
        val csize = b.int.toLong() and MASK32
        val usize = b.int.toLong() and MASK32
        val zip64 = e.compressedSize >= MASK32 || e.uncompressedSize >= MASK32
        if (crc != e.crc32 || (!zip64 && (csize != e.compressedSize || usize != e.uncompressedSize))) {
            throw ZipEntryCorruptException("ZIP-DD-MISMATCH", label + e.name)
        }
    }

    private inner class EntryStream(
        private val e: ZipEntryRecord,
        private val raw: ChannelStream,
        private val entryLimit: Long,
        private val entryCode: String,
        private val counter: AtomicLong,
    ) : InputStream() {
        private val inflater = if (e.method == ZipEntryRecord.DEFLATED) Inflater(true) else null
        private val inBuf = ByteArray(BUF)
        private val crc = CRC32()
        private var produced = 0L
        private var done = false

        override fun read(): Int {
            val one = ByteArray(1)
            return if (read(one, 0, 1) < 0) -1 else one[0].toInt() and 0xFF
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (done) return -1
            if (len == 0) return 0
            val n = if (inflater == null) raw.read(b, off, len) else inflate(b, off, len)
            if (n < 0) {
                finish()
                return -1
            }
            count(n)
            crc.update(b, off, n)
            return n
        }

        private fun inflate(b: ByteArray, off: Int, len: Int): Int {
            val inf = checkNotNull(inflater)
            while (true) {
                val n = try {
                    inf.inflate(b, off, len)
                } catch (_: DataFormatException) {
                    throw ZipEntryCorruptException("ZIP-INFLATE-ERROR", label + e.name)
                }
                if (n > 0) return n
                if (inf.finished()) return -1
                if (inf.needsDictionary()) throw ZipEntryCorruptException("ZIP-INFLATE-ERROR", label + e.name)
                if (inf.needsInput()) {
                    val r = raw.read(inBuf, 0, inBuf.size)
                    if (r < 0) throw ZipEntryCorruptException("ZIP-INFLATE-ERROR", label + e.name)
                    inf.setInput(inBuf, 0, r)
                }
            }
        }

        private fun count(n: Int) {
            produced += n
            if (produced > entryLimit) throw ZipLimitException(entryCode, label + e.name)
            if (counter.addAndGet(n.toLong()) > limits.maxInflatedBytes) throw ZipLimitException("LIMIT-INFLATED", label + e.name)
            if (produced > RATIO_MIN_BYTES && produced > limits.maxCompressionRatio.toLong() * maxOf(e.compressedSize, 1L)) {
                throw ZipLimitException("LIMIT-RATIO", label + e.name)
            }
            if (produced > e.uncompressedSize) throw ZipEntryCorruptException("ZIP-SIZE-MISMATCH", label + e.name)
        }

        private fun finish() {
            done = true
            if (produced != e.uncompressedSize) throw ZipEntryCorruptException("ZIP-SIZE-MISMATCH", label + e.name)
            if (crc.value != e.crc32 && e.name !in wrongCrcAccepted) throw ZipEntryCorruptException("ZIP-CRC-MISMATCH", label + e.name)
        }

        override fun close() {
            inflater?.end()
            raw.close()
        }
    }

    /** Bounded positional reads from the file; never past [end]. */
    private class ChannelStream(private val ch: ByteSource, start: Long, length: Long) : InputStream() {
        private var pos = start
        private val end = start + length

        override fun read(): Int {
            val one = ByteArray(1)
            return if (read(one, 0, 1) < 0) -1 else one[0].toInt() and 0xFF
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (pos >= end) return -1
            val n = minOf(len.toLong(), end - pos).toInt()
            val buf = ByteBuffer.wrap(b, off, n)
            val r = ch.read(buf, pos)
            if (r <= 0) return -1
            pos += r
            return r
        }

        override fun close() {
            ch.close()
        }
    }

    public companion object {
        private const val EOCD_SIG = 0x06054b50L
        private const val CD_SIG = 0x02014b50L
        private const val LFH_SIG = 0x04034b50L
        private const val DD_SIG = 0x08074b50L
        private const val ZIP64_LOCATOR_SIG = 0x07064b50L
        private const val ZIP64_EOCD_SIG = 0x06064b50L
        private const val EOCD_SIZE = 22
        private const val MAX_COMMENT = 65_535
        private const val CD_HEADER = 46
        private const val LFH_HEADER = 30
        private const val LOCATOR_SIZE = 20
        private const val ZIP64_EOCD_MIN = 56
        private const val ZIP64_FULL = 24
        private const val UNICODE_PATH = 0x7075
        private const val MASK32 = 0xFFFFFFFFL
        private const val MASK16 = 0xFFFF
        private const val DD_MIN = 12
        private const val DD_MAX_CLASSIC = 16
        private const val BUF = 64 * 1024
        private const val RATIO_MIN_BYTES = 1L shl 20

        /** `classes.dex`, `classes2.dex`, … at any container path. */
        internal fun isDexName(name: String): Boolean = Regex("(^|/)classes[0-9]*\\.dex$").containsMatchIn(name)

        /** Opens [path]; structural failures become [IngestException] (`CBM-E005`/`CBM-E008`). */
        public fun open(path: Path, limits: Limits): ZipArchive = open(FileSource(path), limits, AtomicLong(), "")

        /** Opens [source] (owned by the archive); [inflated] is shared with the enclosing archive. */
        public fun open(source: ByteSource, limits: Limits, inflated: AtomicLong, label: String): ZipArchive {
            try {
                return parse(source, limits, inflated, label)
            } catch (e: Throwable) {
                source.close()
                throw e
            }
        }

        private fun notZip(): Nothing = throw IngestException(IngestCodes.UNKNOWN, "ZIP-NO-EOCD", "not a zip")

        private fun fatal(detail: String): Nothing = throw IngestException(IngestCodes.NOT_INSTALLABLE, detail, "Android would refuse this file")

        private fun parse(ch: ByteSource, limits: Limits, inflated: AtomicLong, label: String): ZipArchive {
            val len = ch.size
            if (len < EOCD_SIZE) notZip()
            val problems = mutableListOf<ZipProblem>()
            val anomalies = mutableListOf<Pair<String, String?>>()

            // EOCD: last min(len, 65535+22) bytes, first signature found from the end (libziparchive 300–313).
            val tailLen = minOf(len, (MAX_COMMENT + EOCD_SIZE).toLong()).toInt()
            val tail = ByteBuffer.allocate(tailLen).order(ByteOrder.LITTLE_ENDIAN)
            readFully(ch, tail, len - tailLen)
            var eocdInTail = -1
            for (i in tailLen - EOCD_SIZE downTo 0) {
                if (tail.getInt(i).toLong() and MASK32 == EOCD_SIG) {
                    eocdInTail = i
                    break
                }
            }
            if (eocdInTail < 0) notZip()
            val eocdOffset = len - tailLen + eocdInTail
            val commentLen = tail.getShort(eocdInTail + 20).toInt() and MASK16
            val trailing = eocdOffset + EOCD_SIZE + commentLen != len
            if (trailing) problems += ZipProblem("ZIP-TRAILING-BYTES", null)

            // When the EOCD does not end the file, libziparchive stops there (319–326): report that, not a later effect.
            fun fatal(detail: String): Nothing = Companion.fatal(if (trailing) "ZIP-TRAILING-BYTES" else detail)
            var count = (tail.getShort(eocdInTail + 10).toInt() and MASK16).toLong()
            var cdSize = tail.getInt(eocdInTail + 12).toLong() and MASK32
            var cdOffset = tail.getInt(eocdInTail + 16).toLong() and MASK32
            val diskEntries = tail.getShort(eocdInTail + 8).toInt() and MASK16
            var cdLimit = eocdOffset
            var zip64Conflict = false
            val saturated = count == MASK16.toLong() || diskEntries == MASK16 || cdSize == MASK32 || cdOffset == MASK32
            // libziparchive looks for the ZIP64 records when the comment length is 0xFFFF too.
            if (saturated || commentLen == MASK16) {
                val loc = ByteBuffer.allocate(LOCATOR_SIZE).order(ByteOrder.LITTLE_ENDIAN)
                if (eocdOffset >= LOCATOR_SIZE) readFully(ch, loc, eocdOffset - LOCATOR_SIZE)
                if (eocdOffset < LOCATOR_SIZE || loc.getInt(0).toLong() and MASK32 != ZIP64_LOCATOR_SIG) {
                    if (saturated) fatal("ZIP-ZIP64-MISSING")
                    // Only the comment length asked for them: Android refuses, a forced scan reads the classic fields.
                    problems += ZipProblem("ZIP-ZIP64-MISSING", null)
                } else {
                    val recOffset = loc.getLong(8)
                    if (recOffset < 0 || recOffset > eocdOffset - LOCATOR_SIZE - ZIP64_EOCD_MIN) fatal("ZIP-ZIP64-OFFSET")
                    val rec = ByteBuffer.allocate(ZIP64_EOCD_MIN).order(ByteOrder.LITTLE_ENDIAN)
                    readFully(ch, rec, recOffset)
                    if (rec.getInt(0).toLong() and MASK32 != ZIP64_EOCD_SIG) fatal("ZIP-ZIP64-MISSING")
                    fun differs(classic: Long, saturated: Long, zip64: Long) = classic != saturated && classic != zip64
                    zip64Conflict = differs(count, MASK16.toLong(), rec.getLong(32)) ||
                        differs(cdSize, MASK32, rec.getLong(40)) || differs(cdOffset, MASK32, rec.getLong(48))
                    count = rec.getLong(32)
                    cdSize = rec.getLong(40)
                    cdOffset = rec.getLong(48)
                    cdLimit = recOffset
                }
            }
            // ZIP64 values go up to 2^63 - 1: compared by subtraction, because a sum could overflow.
            if (count < 0 || cdSize < 0 || cdOffset < 0 || cdOffset > cdLimit || cdSize > cdLimit - cdOffset) fatal("ZIP-CD-BOUNDS")
            if (count == 0L) fatal("ZIP-EMPTY")
            // Checked before any per-entry object exists (§4.7).
            if (count > limits.maxEntries) return ZipArchive(ch, len, emptyList(), problems, anomalies, true, limits, inflated, label)
            if (cdOffset + cdSize < cdLimit) anomalies += "ZIP-CD-GAP" to null
            if (count * CD_HEADER > cdSize) fatal("ZIP-CD-BOUNDS")

            // Preamble (libziparchive 650–663) and a shifted archive.
            val sig = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN)
            readFully(ch, sig, 0)
            if (sig.getInt(0).toLong() and MASK32 != LFH_SIG) problems += ZipProblem("ZIP-PREAMBLE", null)
            sig.clear()
            readFully(ch, sig, cdOffset)
            if (sig.getInt(0).toLong() and MASK32 != CD_SIG) fatal("ZIP-PREAMBLE")

            val records = ArrayList<ZipEntryRecord>(count.toInt())
            val seen = HashSet<String>()
            var fullZip64Extra = false
            var pos = cdOffset
            val cdEnd = cdOffset + cdSize
            val hdr = ByteBuffer.allocate(CD_HEADER).order(ByteOrder.LITTLE_ENDIAN)
            repeat(count.toInt()) {
                if (pos + CD_HEADER > cdEnd) fatal("ZIP-CD-RECORD")
                hdr.clear()
                readFully(ch, hdr, pos)
                if (hdr.getInt(0).toLong() and MASK32 != CD_SIG) fatal("ZIP-CD-RECORD")
                val flags = hdr.getShort(8).toInt() and MASK16
                val method = hdr.getShort(10).toInt() and MASK16
                val crc = hdr.getInt(16).toLong() and MASK32
                var csize = hdr.getInt(20).toLong() and MASK32
                var usize = hdr.getInt(24).toLong() and MASK32
                val nameLen = hdr.getShort(28).toInt() and MASK16
                val extraLen = hdr.getShort(30).toInt() and MASK16
                val commentLen2 = hdr.getShort(32).toInt() and MASK16
                var localOffset = hdr.getInt(42).toLong() and MASK32
                val unixMode = hdr.getInt(38) ushr 16
                val madeByHost = hdr.get(5).toInt() and 0xFF
                val next = pos + CD_HEADER + nameLen + extraLen + commentLen2
                if (next > cdEnd) fatal("ZIP-CD-RECORD")
                val nameBytes = ByteArray(nameLen).also { readFully(ch, ByteBuffer.wrap(it), pos + CD_HEADER) }
                val extra = ByteArray(extraLen).also { readFully(ch, ByteBuffer.wrap(it), pos + CD_HEADER + nameLen) }
                var badExtra = false
                if (csize == MASK32 || usize == MASK32 || localOffset == MASK32) {
                    val z = zip64Values(extra, usize == MASK32, csize == MASK32, localOffset == MASK32)
                    if (z != null) {
                        if (z.all { it != null } && (usize != MASK32 || csize != MASK32 || localOffset != MASK32)) fullZip64Extra = true
                        // A full extra field replaces values that are not saturated too.
                        fun over(classic: Long, value: Long?): Long {
                            if (value == null) return classic
                            if (classic != MASK32 && classic != value) zip64Conflict = true
                            return value
                        }
                        usize = over(usize, z[0])
                        csize = over(csize, z[1])
                        localOffset = over(localOffset, z[2])
                    } else {
                        // With a saturated offset libziparchive fails on open, else when the entry is looked up.
                        if (localOffset == MASK32) fatal("ZIP-ZIP64-EXTRA")
                        badExtra = true
                    }
                }
                pos = next
                val name = decodeName(nameBytes)
                if (name == null) {
                    problems += ZipProblem("ZIP-NAME-ENCODING", null)
                    return@repeat
                }
                if (!seen.add(name)) {
                    problems += ZipProblem("ZIP-DUPLICATE", name)
                    return@repeat
                }
                if (badExtra) {
                    problems += ZipProblem("ZIP-ZIP64-EXTRA", name)
                    return@repeat
                }
                if (localOffset < 0 || localOffset >= cdOffset || csize < 0 || usize < 0) {
                    problems += ZipProblem("ZIP-LOCAL-OFFSET", name)
                    return@repeat
                }
                val r = checkLocal(ch, len, cdOffset, name, nameBytes, flags, method, crc, csize, usize, localOffset, problems, anomalies)
                if (r != null) records += r.copy(unixMode = unixMode, madeByHost = madeByHost)
                nameAnomaly(name)?.let { anomalies += it to name }
            }
            // Overlapping data ranges (Android does not check; A.19 signal).
            val byOffset = records.sortedBy { it.localOffset }
            for (i in 1 until byOffset.size) {
                val prev = byOffset[i - 1]
                if (byOffset[i].localOffset < prev.dataOffset + prev.compressedSize) anomalies += "ZIP-OVERLAP" to byOffset[i].name
            }
            return ZipArchive(ch, len, records, problems, anomalies, false, limits, inflated, label, pos != cdEnd, zip64Conflict, fullZip64Extra, cdOffset)
        }

        private fun checkLocal(
            ch: ByteSource, len: Long, cdOffset: Long, name: String, nameBytes: ByteArray, flags: Int, method: Int, crc: Long,
            csize: Long, usize: Long, localOffset: Long, problems: MutableList<ZipProblem>, anomalies: MutableList<Pair<String, String?>>,
        ): ZipEntryRecord? {
            if (localOffset + LFH_HEADER > len) {
                problems += ZipProblem("ZIP-LOCAL-HEADER", name)
                return null
            }
            val lh = ByteBuffer.allocate(LFH_HEADER).order(ByteOrder.LITTLE_ENDIAN)
            readFully(ch, lh, localOffset)
            if (lh.getInt(0).toLong() and MASK32 != LFH_SIG) {
                problems += ZipProblem("ZIP-LOCAL-HEADER", name)
                return null
            }
            val lFlags = lh.getShort(6).toInt() and MASK16
            val lCrc = lh.getInt(14).toLong() and MASK32
            var lCsize = lh.getInt(18).toLong() and MASK32
            var lUsize = lh.getInt(22).toLong() and MASK32
            val lNameLen = lh.getShort(26).toInt() and MASK16
            val lExtraLen = lh.getShort(28).toInt() and MASK16
            val dataOffset = localOffset + LFH_HEADER + lNameLen + lExtraLen
            if (dataOffset > cdOffset) {
                problems += ZipProblem("ZIP-DATA-BOUNDS", name)
                return null
            }
            val lName = ByteArray(lNameLen).also { readFully(ch, ByteBuffer.wrap(it), localOffset + LFH_HEADER) }
            if (!lName.contentEquals(nameBytes)) {
                problems += ZipProblem("ZIP-NAME-MISMATCH", name)
                return null
            }
            val localDd = lFlags and ZipEntryRecord.FLAG_DATA_DESCRIPTOR != 0
            if (localDd != (flags and ZipEntryRecord.FLAG_DATA_DESCRIPTOR != 0)) anomalies += "ZIP-DD-FLAG-MISMATCH" to name
            if (lCsize == MASK32 || lUsize == MASK32) {
                // libziparchive wants both sizes saturated here, with or without a data descriptor.
                val lExtra = ByteArray(lExtraLen).also { readFully(ch, ByteBuffer.wrap(it), localOffset + LFH_HEADER + lNameLen) }
                val z = if (lCsize == lUsize) zip64Values(lExtra, true, true, false) else null
                if (z == null) {
                    problems += ZipProblem("ZIP-ZIP64-EXTRA", name)
                    return null
                }
                lUsize = z[0] ?: lUsize
                lCsize = z[1] ?: lCsize
            }
            if (!localDd) {
                if (lCrc != crc || lCsize != csize || lUsize != usize) {
                    problems += ZipProblem("ZIP-LOCAL-MISMATCH", name)
                    return null
                }
            }
            // dataOffset <= cdOffset here; adding a ZIP64 size to it could overflow.
            val room = cdOffset - dataOffset
            if (csize > room || (method == ZipEntryRecord.STORED && usize > room)) {
                problems += ZipProblem("ZIP-DATA-BOUNDS", name)
                return null
            }
            return ZipEntryRecord(name, method, flags, crc, csize, usize, localOffset, dataOffset, localDd)
        }

        /**
         * The uncompressed size, compressed size and local offset of the first ZIP64 extra field (0x0001), read as
         * libziparchive does: the saturated values in this order, or all three of a 24-byte field (28 with a disk
         * number). Null where libziparchive fails: no field, or one whose size is not what was read.
         */
        private fun zip64Values(extra: ByteArray, wantU: Boolean, wantC: Boolean, wantOff: Boolean): Array<Long?>? {
            val b = ByteBuffer.wrap(extra).order(ByteOrder.LITTLE_ENDIAN)
            while (b.remaining() > 4) {
                val id = b.short.toInt() and MASK16
                var size = b.short.toInt() and MASK16
                if (size > b.remaining()) return null
                if (id != 1) {
                    b.position(b.position() + size)
                    continue
                }
                if (size == ZIP64_FULL + 4) size = ZIP64_FULL
                val full = size == ZIP64_FULL
                val wanted = listOf(wantU || full, wantC || full, wantOff || full)
                if (size != wanted.count { it } * Long.SIZE_BYTES) return null
                return Array(wanted.size) { if (wanted[it]) b.long else null }
            }
            return null
        }

        /** Strict UTF-8 without NUL (libziparchive `entry_name_utils-inl.h`); null if invalid. */
        private fun decodeName(b: ByteArray): String? {
            if (b.isEmpty() || b.any { it.toInt() == 0 }) return null
            return try {
                Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(b)).toString()
            } catch (_: CharacterCodingException) {
                null
            }
        }

        private fun nameAnomaly(name: String): String? = when {
            name.contains('\\') -> "ZIP-NAME-BACKSLASH"
            name.startsWith("/") || Regex("^[A-Za-z]:").containsMatchIn(name) -> "ZIP-NAME-ABSOLUTE"
            name.split('/').any { it == ".." } -> "ZIP-NAME-DOTDOT"
            else -> null
        }

        internal fun readFully(ch: ByteSource, b: ByteBuffer, at: Long) {
            var p = at
            while (b.hasRemaining()) {
                val n = ch.read(b, p)
                if (n < 0) throw IngestException(IngestCodes.NOT_INSTALLABLE, "ZIP-TRUNCATED", "file ends early")
                p += n
            }
        }
    }
}

