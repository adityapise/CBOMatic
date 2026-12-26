package dev.cbomatic.analyzers.signing

/** Raw bytes of one container (the APK file), read through [dev.cbomatic.api.ArtifactView.readRaw]. */
public class RawInput(public val size: Long, private val reader: (Long, ByteArray, Int, Int) -> Int) {
    /** Exactly [n] bytes at [pos]; [SigningBlockException] if the input ends early. */
    public fun readFully(pos: Long, n: Int): ByteArray {
        if (pos < 0 || n < 0 || pos + n > size) throw SigningBlockException(SigningBlockReader.MALFORMED)
        val out = ByteArray(n)
        var done = 0
        while (done < n) {
            val r = reader(pos + done, out, done, n - done)
            if (r <= 0) throw SigningBlockException(SigningBlockReader.MALFORMED)
            done += r
        }
        return out
    }
}

/** A stable problem code (§11.4); never parser text. */
public class SigningBlockException(public val code: String) : Exception(code)

/** One id-value pair of the APK Signing Block; [offset] is the value's file offset. */
public class SigningBlockPair(public val id: Int, public val offset: Long, public val value: ByteArray) {
    public val size: Int get() = value.size
    public val hexId: String get() = SigningBlockReader.hex(id)
}

/** The APK Signing Block: file offset, total size (incl. both size fields and the magic) and its pairs in file order. */
public class SigningBlock(public val offset: Long, public val totalSize: Long, public val pairs: List<SigningBlockPair>)

/** A v2/v3/v3.1/v3.2 signature scheme; ids are format constants (AOSP, M0-06), mirrored in `signing-blocks.yaml`. */
public enum class Scheme(public val blockId: Int, public val label: String, public val hasSdkRange: Boolean) {
    V2(0x7109871a, "v2", false),
    V3(0xf05368c0.toInt(), "v3", true),
    V31(0x1b93ad61, "v3.1", true),
    V32(0x70e1c89f, "v3.2", true),
    ;

    public companion object {
        public fun of(id: Int): Scheme? = entries.firstOrNull { it.blockId == id }
    }
}

/** A signer additional attribute (id, raw value). */
public class SignerAttribute(public val id: Int, public val value: ByteArray) {
    /** The value as a little-endian int (hybrid min/max SDK attributes); null if it is not 4 bytes. */
    public val intValue: Int? get() = if (value.size == 4) LeBuf(value).i32() else null
}

/** One lineage node: the certificate and the algorithm id the next key's signature used (apksig `V3SigningCertificateLineage`). */
public class LineageNode(public val certificate: ByteArray, public val signatureAlgorithm: Int)

/** One signer of a v2/v3-format block. [minSdk]/[maxSdk] are null for v2. */
public class BlockSigner(
    public val scheme: Scheme,
    public val index: Int,
    public val signatureAlgorithms: List<Int>,
    public val certificates: List<ByteArray>,
    public val publicKey: ByteArray,
    public val minSdk: Int?,
    public val maxSdk: Int?,
    public val attributes: List<SignerAttribute>,
) {
    public fun attribute(id: Int): SignerAttribute? = attributes.firstOrNull { it.id == id }

    /** Lineage (proof-of-rotation attribute, v3 only); empty when absent. */
    public fun lineage(): List<LineageNode> = attribute(SigningBlockReader.PROOF_OF_ROTATION_ATTR_ID)?.let { SigningBlockReader.lineage(it.value) }.orEmpty()
}

/**
 * Own APK Signing Block reader (§5.4, ~150 lines; fuzzed in T06). Finds the EOCD, the block before the central
 * directory, and every id-value pair; parses v2/v3-format signer lists (v3.2 uses the v3 format: AOSP
 * android-17.0.0_r2, apksig 9.7.0-alpha01 `V3SchemeVerifier.setBlockId`). Every length read from the input is checked
 * against the bytes left before it is used; nothing is allocated from a header claim beyond [maxBlockBytes].
 */
public object SigningBlockReader {
    public const val MALFORMED: String = "SIGNING-BLOCK-MALFORMED"
    public const val SIGNER_MALFORMED: String = "SIGNING-SIGNER-MALFORMED"
    public const val TOO_LARGE: String = "SIGNING-BLOCK-TOO-LARGE"
    public const val ZIP64: String = "SIGNING-ZIP64-UNSUPPORTED"

    public const val PROOF_OF_ROTATION_ATTR_ID: Int = 0x3ba06f8c
    public const val HYBRID_MIN_SDK_ATTR_ID: Int = 0xbf940529.toInt()
    public const val HYBRID_MAX_SDK_ATTR_ID: Int = 0x9f06b79c.toInt()

    private const val EOCD_SIG = 0x06054b50
    private const val EOCD_MIN = 22
    private const val MAX_COMMENT = 0xffff
    private const val FOOTER = 24
    private val MAGIC = "APK Sig Block 42".toByteArray(Charsets.US_ASCII)

    public fun hex(id: Int): String = "0x%08x".format(id)

    /** The block of [raw], or null when the file has none (v1-only APK). */
    public fun read(raw: RawInput, maxBlockBytes: Long): SigningBlock? {
        val cdOffset = centralDirectoryOffset(raw)
        if (cdOffset < FOOTER + 8) return null
        val footer = raw.readFully(cdOffset - FOOTER, FOOTER)
        if (!footer.copyOfRange(8, FOOTER).contentEquals(MAGIC)) return null
        val sizeInFooter = LeBuf(footer).u64()
        if (sizeInFooter < FOOTER || sizeInFooter > cdOffset - 8) throw SigningBlockException(MALFORMED)
        val total = sizeInFooter + 8
        if (total > maxBlockBytes || total > Int.MAX_VALUE) throw SigningBlockException(TOO_LARGE)
        val start = cdOffset - total
        val block = raw.readFully(start, total.toInt())
        val b = LeBuf(block)
        if (b.u64() != sizeInFooter) throw SigningBlockException(MALFORMED)
        val pairsEnd = block.size - FOOTER
        val pairs = mutableListOf<SigningBlockPair>()
        while (b.pos < pairsEnd) {
            if (pairsEnd - b.pos < 8) throw SigningBlockException(MALFORMED)
            val len = b.u64()
            if (len < 4 || len > pairsEnd - b.pos) throw SigningBlockException(MALFORMED)
            val id = b.i32()
            val valueAt = b.pos
            pairs += SigningBlockPair(id, start + valueAt, block.copyOfRange(valueAt, valueAt + len.toInt() - 4))
            b.pos = valueAt + len.toInt() - 4
        }
        return SigningBlock(start, total, pairs)
    }

    /** EOCD search from the end (comment ≤ 65535 bytes); the comment length must reach the end of the file exactly. */
    private fun centralDirectoryOffset(raw: RawInput): Long {
        if (raw.size < EOCD_MIN) throw SigningBlockException(MALFORMED)
        val tailLen = minOf(raw.size, (EOCD_MIN + MAX_COMMENT).toLong()).toInt()
        val tail = raw.readFully(raw.size - tailLen, tailLen)
        for (i in tailLen - EOCD_MIN downTo 0) {
            val t = LeBuf(tail, i)
            if (t.i32() != EOCD_SIG) continue
            t.pos = i + 20
            if (t.u16() != tailLen - i - EOCD_MIN) continue
            t.pos = i + 12
            val cdSize = t.u32()
            val cdOffset = t.u32()
            if (cdOffset == 0xffffffffL || cdSize == 0xffffffffL) throw SigningBlockException(ZIP64)
            if (cdOffset + cdSize > raw.size - tailLen + i) throw SigningBlockException(MALFORMED)
            return cdOffset
        }
        throw SigningBlockException(MALFORMED)
    }

    /** Signers of a v2/v3/v3.1/v3.2 block value. */
    public fun signers(scheme: Scheme, value: ByteArray): List<BlockSigner> = guard {
        val list = LeBuf(value).lp()
        val out = mutableListOf<BlockSigner>()
        while (list.hasRemaining()) out += signer(scheme, out.size, list.lp())
        if (out.isEmpty()) throw SigningBlockException(SIGNER_MALFORMED)
        out
    }

    private fun signer(scheme: Scheme, index: Int, s: LeBuf): BlockSigner {
        val signed = s.lp()
        val digests = signed.lp()
        while (digests.hasRemaining()) digests.lp()
        val certs = signed.lp().let { c -> buildList { while (c.hasRemaining()) add(c.lp().rest()) } }
        val signedMin = if (scheme.hasSdkRange) signed.i32() else null
        val signedMax = if (scheme.hasSdkRange) signed.i32() else null
        val attrs = signed.lp().let { a ->
            buildList {
                while (a.hasRemaining()) {
                    val attr = a.lp()
                    add(SignerAttribute(attr.i32(), attr.rest()))
                }
            }
        }
        if (scheme.hasSdkRange) {
            // The unsigned copy of the range must match the signed one (apksig V3SchemeVerifier).
            if (s.i32() != signedMin || s.i32() != signedMax) throw SigningBlockException(SIGNER_MALFORMED)
        }
        val sigs = s.lp()
        val algs = buildList {
            while (sigs.hasRemaining()) {
                val sig = sigs.lp()
                add(sig.i32())
                sig.lp()
            }
        }
        val key = s.lp().rest()
        return BlockSigner(scheme, index, algs, certs, key, signedMin, signedMax, attrs)
    }

    /** Proof-of-rotation value: u32 version 1, then length-prefixed nodes (apksig `V3SigningCertificateLineage`). */
    internal fun lineage(value: ByteArray): List<LineageNode> = guard {
        val b = LeBuf(value)
        if (b.i32() != 1) throw SigningBlockException(SIGNER_MALFORMED)
        buildList {
            while (b.hasRemaining()) {
                val node = b.lp()
                val signed = node.lp()
                val cert = signed.lp().rest()
                val parentAlg = signed.i32()
                add(LineageNode(cert, parentAlg))
            }
        }
    }

    private inline fun <T> guard(block: () -> T): T = try {
        block()
    } catch (_: IndexOutOfBoundsException) {
        throw SigningBlockException(SIGNER_MALFORMED)
    }
}

/** Little-endian cursor over [b] from [pos] to [end]; every read checks the bytes left. */
internal class LeBuf(private val b: ByteArray, var pos: Int = 0, private val end: Int = b.size) {
    fun hasRemaining(): Boolean = pos < end

    private fun need(n: Int) {
        if (n < 0 || n > end - pos) throw IndexOutOfBoundsException("short")
    }

    fun i32(): Int {
        need(4)
        val v = (b[pos].toInt() and 0xff) or ((b[pos + 1].toInt() and 0xff) shl 8) or
            ((b[pos + 2].toInt() and 0xff) shl 16) or ((b[pos + 3].toInt() and 0xff) shl 24)
        pos += 4
        return v
    }

    fun u16(): Int {
        need(2)
        val v = (b[pos].toInt() and 0xff) or ((b[pos + 1].toInt() and 0xff) shl 8)
        pos += 2
        return v
    }

    fun u32(): Long = i32().toLong() and 0xffffffffL

    fun u64(): Long {
        val lo = u32()
        val hi = u32()
        if (hi > Int.MAX_VALUE) throw SigningBlockException(SigningBlockReader.MALFORMED)
        return (hi shl 32) or lo
    }

    /** A u32 length-prefixed slice; the cursor moves past it. */
    fun lp(): LeBuf {
        val n = u32()
        if (n > end - pos) throw IndexOutOfBoundsException("short")
        val s = LeBuf(b, pos, pos + n.toInt())
        pos += n.toInt()
        return s
    }

    fun rest(): ByteArray = b.copyOfRange(pos, end).also { pos = end }
}
