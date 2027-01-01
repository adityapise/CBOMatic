package dev.cbomatic.fixtures

import java.io.ByteArrayOutputStream
import java.util.Random
import java.util.zip.CRC32
import java.util.zip.Deflater
import java.util.zip.DeflaterOutputStream

/**
 * Writes zips byte by byte so tests can build every odd case of A.18 / M0-07: duplicate names, local-header name
 * mismatch, data descriptors, ZIP64 records, preamble bytes, zip bombs, zip-slip names, encrypted flag, unknown
 * methods, bytes after the EOCD comment, a fake EOCD inside the comment, CD gaps and overlapping entries.
 */
class ZipBuilder {
    /** One entry. Every `local*` / `cd*` override replaces the value that would otherwise be written. */
    class Entry(
        val name: ByteArray,
        val data: ByteArray,
        var method: Int = DEFLATED,
        var flags: Int = UTF8_FLAG,
        /** Write the CRC and sizes in a trailing data descriptor (bit 3) instead of the local header. */
        var dataDescriptor: Boolean = false,
        /** Name bytes for the local header only. */
        var localName: ByteArray? = null,
        var localFlags: Int? = null,
        var localCrc: Long? = null,
        var localUncompressedSize: Long? = null,
        var cdCrc: Long? = null,
        var cdUncompressedSize: Long? = null,
        /** CRC written in the data descriptor. */
        var descriptorCrc: Long? = null,
        /** Raw compressed bytes; default: stored data, or raw deflate of [data]. */
        var rawPayload: ByteArray? = null,
        /** Store this entry with the next entry's local header and data as its own data (overlapping ranges). */
        var containsNext: Boolean = false,
        /** Write ZIP64 extra fields for sizes and offset in CD and local header. */
        var zip64: Boolean = false,
        /** Unix file mode in the central directory (made-by host 3), e.g. `0xA1FF` for a symbolic link. */
        var unixMode: Int? = null,
        /** Made-by host written with [unixMode]: 3 Unix, 19 macOS, 0 DOS. */
        var madeByHost: Int = 3,
        /** Extra fields of the central directory and of the local header, after the ZIP64 one. */
        var cdExtra: ByteArray = ByteArray(0),
        var localExtra: ByteArray = ByteArray(0),
        var localMethod: Int? = null,
        /** Compressed size in the local header of an entry with a data descriptor (writers put 0). */
        var localDescriptorCompressedSize: Long? = null,
        /** Bytes after the data (and descriptor) that no directory entry covers. */
        var after: ByteArray = ByteArray(0),
    )

    val entries: MutableList<Entry> = mutableListOf()
    var preamble: ByteArray = ByteArray(0)

    /** Bytes between the end of the central directory and the EOCD (Android accepts them). */
    var cdGap: ByteArray = ByteArray(0)
    var comment: ByteArray = ByteArray(0)

    /** Bytes after the EOCD comment (Android rejects them). */
    var trailing: ByteArray = ByteArray(0)

    /** Write ZIP64 EOCD record + locator and saturate the classic EOCD fields. */
    var zip64Eocd: Boolean = false

    /** Entry count written in the EOCD (default: real count). */
    var eocdEntryCount: Long? = null

    /** cdOffset written in the EOCD (default: real offset). */
    var eocdCdOffset: Long? = null

    /** cdSize written in the EOCD (default: real size). */
    var eocdCdSize: Long? = null

    fun add(name: String, data: ByteArray, method: Int = DEFLATED, configure: Entry.() -> Unit = {}): ZipBuilder = apply {
        entries += Entry(name.toByteArray(Charsets.UTF_8), data, method).apply(configure)
    }

    fun addRawName(name: ByteArray, data: ByteArray, method: Int = STORED, configure: Entry.() -> Unit = {}): ZipBuilder = apply {
        entries += Entry(name, data, method).apply(configure)
    }

    /** Drops the entry [name] and adds it again with [data]. */
    fun replace(name: String, data: ByteArray, method: Int = DEFLATED): ZipBuilder = apply {
        val bytes = name.toByteArray(Charsets.UTF_8)
        entries.removeIf { it.name.contentEquals(bytes) }
        add(name, data, method)
    }

    /** Adds [mib] MiB of zeros with correct sizes and CRC, deflated piece by piece: the zeros are never in memory at once. */
    fun addZeros(name: String, mib: Int): ZipBuilder {
        val piece = ByteArray(1 shl 20)
        val crc = CRC32()
        val packed = ByteArrayOutputStream()
        val deflater = Deflater(Deflater.BEST_COMPRESSION, true)
        DeflaterOutputStream(packed, deflater).use { out ->
            repeat(mib) {
                crc.update(piece)
                out.write(piece)
            }
        }
        deflater.end()
        val size = mib.toLong() shl 20
        return add(name, ByteArray(0)) {
            rawPayload = packed.toByteArray()
            localCrc = crc.value
            cdCrc = crc.value
            localUncompressedSize = size
            cdUncompressedSize = size
        }
    }

    /** Adds empty stored entries `assets/e/<n>` until the zip has [total] entries; ZIP64 from 65 535 on. */
    fun fillTo(total: Int): ZipBuilder = apply {
        while (entries.size < total) add("assets/e/${entries.size}", ByteArray(0), STORED)
        if (total >= 0xFFFF) zip64Eocd = true
    }

    fun build(): ByteArray {
        val out = Out()
        out.bytes(preamble)
        val offsets = LongArray(entries.size)
        val payloads = arrayOfNulls<ByteArray>(entries.size)
        val datas = Array(entries.size) { entries[it].data }
        var embedded = -1
        for ((i, e) in entries.withIndex()) {
            if (i == embedded) continue
            if (e.containsNext) {
                val next = entries[i + 1]
                val nextPayload = next.rawPayload ?: if (next.method == DEFLATED) deflate(next.data) else next.data
                payloads[i + 1] = nextPayload
                val inner = Out().also { localRecord(it, next, nextPayload) }.toByteArray()
                datas[i] = inner
                embedded = i + 1
            }
            val data = datas[i]
            val payload = e.rawPayload ?: if (e.method == DEFLATED) deflate(data) else data
            payloads[i] = payload
            offsets[i] = out.size().toLong()
            if (e.containsNext) offsets[i + 1] = offsets[i] + 30 + (e.localName ?: e.name).size
            val crc = crc(data)
            val name = e.localName ?: e.name
            val extra = if (e.zip64) zip64Extra(data.size.toLong(), payload.size.toLong(), null) else ByteArray(0)
            val localExtra = extra + e.localExtra
            out.u32(LFH_SIG)
            out.u16(if (e.zip64) 45 else 20)
            out.u16(e.localFlags ?: (e.flags or if (e.dataDescriptor) DD_FLAG else 0))
            out.u16(e.localMethod ?: e.method)
            out.u16(0)
            out.u16(0x21)
            if (e.dataDescriptor) {
                out.u32(0)
                out.u32(e.localDescriptorCompressedSize ?: 0)
                out.u32(0)
            } else {
                out.u32(e.localCrc ?: crc)
                out.u32(if (e.zip64) MAX32 else payload.size.toLong())
                out.u32(if (e.zip64) MAX32 else e.localUncompressedSize ?: data.size.toLong())
            }
            out.u16(name.size)
            out.u16(localExtra.size)
            out.bytes(name)
            out.bytes(localExtra)
            out.bytes(payload)
            if (e.dataDescriptor) {
                out.u32(DD_SIG)
                out.u32(e.descriptorCrc ?: crc)
                out.u32(payload.size.toLong())
                out.u32(data.size.toLong())
            }
            out.bytes(e.after)
        }
        val cdOffset = out.size().toLong()
        for ((i, e) in entries.withIndex()) {
            val src = i
            val payload = payloads[src]!!
            val data = datas[src]
            val zip64 = e.zip64
            val extra = if (zip64) zip64Extra(data.size.toLong(), payload.size.toLong(), offsets[src]) else ByteArray(0)
            val cdExtra = extra + e.cdExtra
            out.u32(CD_SIG)
            out.u16((if (zip64) 45 else 20) or if (e.unixMode != null) e.madeByHost shl 8 else 0)
            out.u16(if (zip64) 45 else 20)
            out.u16(e.flags or if (e.dataDescriptor) DD_FLAG else 0)
            out.u16(e.method)
            out.u16(0)
            out.u16(0x21)
            out.u32(e.cdCrc ?: crc(data))
            out.u32(if (zip64) MAX32 else payload.size.toLong())
            out.u32(if (zip64) MAX32 else e.cdUncompressedSize ?: data.size.toLong())
            out.u16(e.name.size)
            out.u16(cdExtra.size)
            out.u16(0)
            out.u16(0)
            out.u16(0)
            out.u32((e.unixMode ?: 0).toLong() shl 16)
            out.u32(if (zip64) MAX32 else offsets[src])
            out.bytes(e.name)
            out.bytes(cdExtra)
        }
        val cdSize = out.size().toLong() - cdOffset
        out.bytes(cdGap)
        val count = eocdEntryCount ?: entries.size.toLong()
        if (zip64Eocd) {
            val recOffset = out.size().toLong()
            out.u32(ZIP64_EOCD_SIG)
            out.u64(44)
            out.u16(45)
            out.u16(45)
            out.u32(0)
            out.u32(0)
            out.u64(count)
            out.u64(count)
            out.u64(eocdCdSize ?: cdSize)
            out.u64(eocdCdOffset ?: cdOffset)
            out.u32(ZIP64_LOCATOR_SIG)
            out.u32(0)
            out.u64(recOffset)
            out.u32(1)
        }
        out.u32(EOCD_SIG)
        out.u16(0)
        out.u16(0)
        out.u16(if (zip64Eocd) 0xFFFF else count.toInt() and 0xFFFF)
        out.u16(if (zip64Eocd) 0xFFFF else count.toInt() and 0xFFFF)
        out.u32(if (zip64Eocd) MAX32 else eocdCdSize ?: cdSize)
        out.u32(if (zip64Eocd) MAX32 else eocdCdOffset ?: cdOffset)
        out.u16(comment.size)
        out.bytes(comment)
        out.bytes(trailing)
        return out.toByteArray()
    }

    /** A whole local record of a stored file, as a reader of local headers would find it. */
    fun hiddenRecord(name: String, data: ByteArray): ByteArray {
        val e = Entry(name.toByteArray(Charsets.UTF_8), data, STORED)
        return Out().also { localRecord(it, e, data) }.toByteArray()
    }

    /** A plain local header + data (no descriptor), used for an entry embedded in another one. */
    private fun localRecord(out: Out, e: Entry, payload: ByteArray) {
        out.u32(LFH_SIG)
        out.u16(20)
        out.u16(e.flags)
        out.u16(e.method)
        out.u16(0)
        out.u16(0x21)
        out.u32(crc(e.data))
        out.u32(payload.size.toLong())
        out.u32(e.data.size.toLong())
        out.u16(e.name.size)
        out.u16(0)
        out.bytes(e.name)
        out.bytes(payload)
    }

    private class Out : ByteArrayOutputStream() {
        fun u16(v: Int) {
            write(v and 0xFF)
            write((v ushr 8) and 0xFF)
        }

        fun u32(v: Long) {
            for (i in 0 until 4) write(((v ushr (8 * i)) and 0xFF).toInt())
        }

        fun u64(v: Long) {
            for (i in 0 until 8) write(((v ushr (8 * i)) and 0xFF).toInt())
        }

        fun bytes(b: ByteArray) = write(b, 0, b.size)
    }

    companion object {
        const val STORED = 0
        const val DEFLATED = 8
        const val ENCRYPTED_FLAG = 0x1
        const val DD_FLAG = 0x8
        const val UTF8_FLAG = 0x800
        const val MAX32 = 0xFFFFFFFFL
        private const val LFH_SIG = 0x04034b50L
        private const val CD_SIG = 0x02014b50L
        private const val EOCD_SIG = 0x06054b50L
        private const val DD_SIG = 0x08074b50L
        private const val ZIP64_EOCD_SIG = 0x06064b50L
        private const val ZIP64_LOCATOR_SIG = 0x07064b50L

        /** AXML magic: a binary manifest is enough for input-type detection. */
        val AXML: ByteArray = byteArrayOf(0x03, 0x00, 0x08, 0x00, 0x10, 0x00, 0x00, 0x00)

        fun crc(b: ByteArray): Long = CRC32().apply { update(b) }.value

        fun deflate(b: ByteArray): ByteArray {
            val d = Deflater(Deflater.BEST_COMPRESSION, true)
            d.setInput(b)
            d.finish()
            val out = ByteArrayOutputStream()
            val buf = ByteArray(64 * 1024)
            while (!d.finished()) out.write(buf, 0, d.deflate(buf))
            d.end()
            return out.toByteArray()
        }

        private fun zip64Extra(usize: Long, csize: Long, offset: Long?): ByteArray {
            val o = Out()
            o.u16(1)
            o.u16(if (offset == null) 16 else 24)
            o.u64(usize)
            o.u64(csize)
            if (offset != null) o.u64(offset)
            return o.toByteArray()
        }

        /** [ZIP64_USIZE], [ZIP64_CSIZE] and [ZIP64_OFFSET]: the values of a ZIP64 extra field in the central directory. */
        const val ZIP64_USIZE = 0
        const val ZIP64_CSIZE = 1
        const val ZIP64_OFFSET = 2

        /** [zip] with ZIP64 value [field] of the last entry (added with `zip64 = true`) set to [value]. */
        fun patchZip64(zip: ByteArray, field: Int, value: Long): ByteArray {
            val header = byteArrayOf(1, 0, 24, 0)
            val extra = (zip.size - header.size downTo 0).first { zip.copyOfRange(it, it + header.size).contentEquals(header) }
            val at = extra + header.size + field * Long.SIZE_BYTES
            return zip.copyOf().also { b -> for (i in 0 until Long.SIZE_BYTES) b[at + i] = (value ushr (8 * i)).toByte() }
        }

        private const val SPARSE_RANDOM = 10 * 1024
        private const val SPARSE_STEP = 1024 * 1024

        /**
         * [size] bytes that deflate to about 1/100: 10 KiB of random bytes at the start of every MiB of zeros. That is
         * under the default ratio limit of 200, so only the total limit can stop a zip full of them.
         */
        fun sparse(size: Int, seed: Long): ByteArray {
            val out = ByteArray(size)
            val random = Random(seed)
            val chunk = ByteArray(SPARSE_RANDOM)
            for (at in 0..size - SPARSE_RANDOM step SPARSE_STEP) {
                random.nextBytes(chunk)
                chunk.copyInto(out, at)
            }
            return out
        }

        /** [levels] archives, each stored inside the next one as [name]. */
        fun nested(levels: Int, name: String): ByteArray {
            var bytes = minimalApk().build()
            repeat(levels - 1) { bytes = minimalApk().add(name, bytes, STORED).build() }
            return bytes
        }

        /** A minimal APK: binary manifest, one DEX, resources. */
        fun minimalApk(): ZipBuilder = ZipBuilder()
            .add("AndroidManifest.xml", AXML)
            .add("classes.dex", "dex\n035\u0000".toByteArray() + ByteArray(100))
            .add("resources.arsc", ByteArray(64) { it.toByte() }, STORED)
    }
}
