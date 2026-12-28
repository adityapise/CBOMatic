package dev.cbomatic.engine.ingest

import dev.cbomatic.fixtures.ZipBuilder
import dev.cbomatic.fixtures.ZipBuilder.Companion.STORED

/** One stored entry of a crafted zip. */
internal typealias Stored = Pair<String, ByteArray>

/**
 * Zips in which another reader (Java, or an older Android) reads [HIDDEN] but this zip reader, taken at its word, does
 * not: the two directories disagree. By default they are JARs; C09 passes APK entries. Where two entry lists are given,
 * their names and data must have the same lengths, so that the two zips have records of the same size.
 */
internal object HiddenClassJars {
    const val HIDDEN = "h/H.class"
    private const val EOCD = 22
    private val klass = byteArrayOf(0xCA.toByte(), 0xFE.toByte(), 0xBA.toByte(), 0xBE.toByte(), 0, 0, 0, 61)
    private val jarShown = listOf("a/A.class" to klass)
    private val jarHidden = listOf(HIDDEN to klass)

    private class Parts(entries: List<Stored>) {
        private val zip = ZipBuilder().apply { entries.forEach { (n, d) -> add(n, d, STORED) } }.build()
        private val cdAt = le(zip, zip.size - EOCD + 16)
        val local = zip.copyOfRange(0, cdAt)
        val cd = zip.copyOfRange(cdAt, zip.size - EOCD)
        val eocd = zip.copyOfRange(zip.size - EOCD, zip.size)

        /** The directory with every local-header offset moved by [by]. */
        fun cdAt(by: Int): ByteArray = cd.copyOf().also { c ->
            var at = 0
            while (at < c.size) {
                put(c, at + 42, le(c, at + 42) + by, 4)
                at += record(c, at)
            }
        }

        /** Offset of the last record in [cd]. */
        fun lastRecord(): Int {
            var at = 0
            while (at + record(cd, at) < cd.size) at += record(cd, at)
            return at
        }

        private fun record(c: ByteArray, at: Int) = 46 + (le(c, at + 28) and 0xFFFF) + (le(c, at + 30) and 0xFFFF) + (le(c, at + 32) and 0xFFFF)
    }

    /** The EOCD counts only [shown]; the directory also holds [hidden]. */
    fun lowCount(shown: List<Stored> = jarShown, hidden: List<Stored> = jarHidden): ByteArray =
        ZipBuilder().apply {
            (shown + hidden).forEach { (n, d) -> add(n, d, STORED) }
            eocdEntryCount = shown.size.toLong()
        }.build()

    /** A second directory in the gap before the EOCD: Java reads the last one, we read the one the EOCD points at. */
    fun gap(shown: List<Stored> = jarShown, other: List<Stored> = jarHidden): ByteArray {
        val a = Parts(shown)
        val h = Parts(other)
        return a.local + a.cd + h.local + h.cd + a.eocd
    }

    /** Java's EOCD reaches the end of the file; ours sits in its comment, followed by one more byte. */
    fun trailing(shown: List<Stored> = jarShown, other: List<Stored> = jarHidden): ByteArray {
        val a = Parts(shown)
        val h = Parts(other)
        // Four bytes of preamble make Java's extra check of our EOCD fail, so that it goes on to the other one.
        val pre = ByteArray(4)
        val oursCd = a.cdAt(pre.size)
        val theirs = h.eocd.copyOf().also { put(it, 20, oursCd.size + EOCD + 1, 2) }
        val oursCdAt = pre.size + a.local.size + h.local.size + h.cd.size + theirs.size
        val ours = a.eocd.copyOf().also { put(it, 16, oursCdAt, 4) }
        return pre + a.local + h.local + h.cd + theirs + oursCd + ours + byteArrayOf(0)
    }

    /**
     * Only "entries on this disk" is saturated: we follow the ZIP64 record, Java and an Android without ZIP64 keep the
     * classic fields. Their directory ends in a record whose extra field holds our directory and the ZIP64 records.
     */
    fun zip64(shown: List<Stored> = jarShown, other: List<Stored> = jarHidden): ByteArray {
        val a = Parts(shown)
        val h = Parts(other)
        val theirs = h.cdAt(a.local.size)
        val theirCdAt = a.local.size + h.local.size
        // Four bytes of extra-field header (id and size) come before our directory.
        val ourCdAt = theirCdAt + theirs.size + 4
        val record = ByteArray(56).also {
            put(it, 0, 0x06064b50, 4)
            put(it, 4, 44, 4)
            put(it, 24, shown.size, 4)
            put(it, 32, shown.size, 4)
            put(it, 40, a.cd.size, 4)
            put(it, 48, ourCdAt, 4)
        }
        val locator = ByteArray(20).also {
            put(it, 0, 0x07064b50, 4)
            put(it, 8, ourCdAt + a.cd.size, 4)
            put(it, 16, 1, 4)
        }
        val inside = a.cd + record + locator
        val tail = ByteArray(4).also { put(it, 0, 0x7777, 2); put(it, 2, inside.size, 2) } + inside
        put(theirs, h.lastRecord() + 30, tail.size, 2)
        val eocd = h.eocd.copyOf().also {
            put(it, 8, 0xFFFF, 2)
            put(it, 12, theirs.size + tail.size, 4)
            put(it, 16, theirCdAt, 4)
        }
        return a.local + h.local + theirs + tail + eocd
    }

    /**
     * One directory record, two local headers of the same name. The record has a saturated uncompressed size and a
     * full 24-byte ZIP64 extra field: Android takes all three values from it, offset included, and so reads [other].
     * A reader that takes only the saturated value keeps the classic offset and reads [shown]. [other] sets bit 3 in
     * its local header, so Android does not compare the CRC; its data starts on a 4-byte boundary.
     */
    fun entryZip64(shown: List<Stored>, other: Stored): ByteArray {
        val a = Parts(shown)
        val h = Parts(listOf(other))
        val name = other.first.toByteArray()
        val pad = (4 - (a.local.size + 30 + name.size) % 4) % 4
        val local = h.local.copyOfRange(0, 30 + name.size).also {
            put(it, 6, ZipBuilder.UTF8_FLAG or ZipBuilder.DD_FLAG, 2)
            put(it, 28, pad, 2)
        } + ByteArray(pad) + other.second
        val at = a.lastRecord()
        val extra = ByteArray(28).also {
            put(it, 0, 1, 2)
            put(it, 2, 24, 2)
            put(it, 4, other.second.size, 4)
            put(it, 12, other.second.size, 4)
            put(it, 20, a.local.size, 4)
        }
        val cd = a.cd + extra
        put(cd, at + 24, -1, 4)
        put(cd, at + 30, extra.size, 2)
        val eocd = a.eocd.copyOf().also {
            put(it, 12, cd.size, 4)
            put(it, 16, a.local.size + local.size, 4)
        }
        return a.local + local + cd + eocd
    }

    /**
     * A second end record in the comment of the first, ending at the end of the file: it has the highest offset, so
     * Android and this reader both take it, and the directory of [shown] is read by neither.
     */
    fun secondEnd(shown: List<Stored> = jarShown, other: List<Stored> = jarHidden): ByteArray {
        val a = Parts(shown)
        val h = Parts(other)
        // [other] starts after the first directory and the first end record; its offsets are absolute.
        val start = a.local.size + a.cd.size + EOCD
        val theirs = h.local + h.cdAt(start) + h.eocd.copyOf().also { put(it, 16, start + h.local.size, 4) }
        val outer = a.eocd.copyOf().also { put(it, 20, theirs.size, 2) }
        return a.local + a.cd + outer + theirs
    }

    /**
     * One `a/A.class` record with a saturated offset only and a 24-byte ZIP64 extra field {size, size, 0}. We take the
     * third value, offset 0; Java takes the first, so its local header sits at offset "size", inside our data.
     */
    fun fullExtra(): ByteArray {
        val size = 100
        val name = "a/A.class".toByteArray()
        val header = 30 + name.size
        val theirs = klass + "HIDDEN".padEnd(size - klass.size, '.').toByteArray()
        val theirLocal = Parts(listOf("a/A.class" to theirs)).local
        val ours = klass + ByteArray(size - header - klass.size) + theirLocal.copyOf(header)
        val a = Parts(listOf("a/A.class" to ours))
        val extra = ByteArray(28).also {
            put(it, 0, 1, 2)
            put(it, 2, 24, 2)
            put(it, 4, size, 4)
            put(it, 12, size, 4)
        }
        val cd = a.cd + extra
        put(cd, 30, extra.size, 2)
        put(cd, 42, -1, 4)
        val local = a.local + theirs
        val eocd = a.eocd.copyOf().also {
            put(it, 12, cd.size, 4)
            put(it, 16, local.size, 4)
        }
        return local + cd + eocd
    }

    private fun le(b: ByteArray, at: Int): Int = (0 until 4).sumOf { if (at + it < b.size) (b[at + it].toInt() and 0xFF) shl (8 * it) else 0 }

    private fun put(b: ByteArray, at: Int, v: Int, n: Int) {
        for (i in 0 until n) b[at + i] = (v ushr (8 * i)).toByte()
    }
}
