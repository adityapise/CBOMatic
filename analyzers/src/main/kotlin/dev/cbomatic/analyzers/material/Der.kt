package dev.cbomatic.analyzers.material

import dev.cbomatic.api.WorkCounter
import java.math.BigInteger

/** One DER TLV inside a byte array: [start] is the tag byte, [valueStart] the first content byte, [end] exclusive. */
public class Tlv(public val tag: Int, public val start: Int, public val valueStart: Int, public val end: Int) {
    public val constructed: Boolean get() = tag and CONSTRUCTED != 0
    public val length: Int get() = end - valueStart

    private companion object {
        const val CONSTRUCTED = 0x20
    }
}

/** Outcome of a strict walk; codes are stable diagnostic text (§11.4). */
public enum class WalkStatus(public val code: String) {
    OK("ASN1-OK"),
    MALFORMED("ASN1-MALFORMED"),
    TOO_DEEP("ASN1-TOO-DEEP"),
    BUDGET("ASN1-BUDGET"),
}

/**
 * Strict DER reading for untrusted input (§4.7, §11.3): every length is checked against the bytes that remain before
 * anything is read or allocated; indefinite lengths, high tag numbers and lengths over 4 bytes are refused; nesting is
 * at most 64; every node counts against a [WorkCounter]. Bouncy Castle only sees bytes that passed [walk].
 */
public object Der {
    public const val MAX_DEPTH: Int = 64

    public const val INTEGER: Int = 0x02
    public const val BIT_STRING: Int = 0x03
    public const val OCTET_STRING: Int = 0x04
    public const val NULL: Int = 0x05
    public const val OID: Int = 0x06
    public const val SEQUENCE: Int = 0x30

    private const val HIGH_TAG = 0x1f
    private const val LONG_FORM = 0x80
    private const val MAX_LENGTH_BYTES = 4

    /** The TLV at [pos] that must end at or before [end]; null if its header or claimed length does not fit. */
    public fun header(b: ByteArray, pos: Int, end: Int): Tlv? {
        if (pos < 0 || pos + 2 > end || end > b.size) return null
        val tag = b[pos].toInt() and 0xff
        if (tag and HIGH_TAG == HIGH_TAG) return null
        val first = b[pos + 1].toInt() and 0xff
        val lenBytes = if (first < LONG_FORM) 0 else first and 0x7f
        if (first == LONG_FORM || lenBytes > MAX_LENGTH_BYTES || pos + 2 + lenBytes > end) return null
        var len = if (lenBytes == 0) first.toLong() else 0L
        for (i in 0 until lenBytes) len = (len shl 8) or (b[pos + 2 + i].toLong() and 0xff)
        val valueStart = pos + 2 + lenBytes
        // The claim is compared with what is really there; nothing is allocated from it.
        if (len > end - valueStart) return null
        return Tlv(tag, pos, valueStart, valueStart + len.toInt())
    }

    /** Walks every TLV in [from, to): lengths nest exactly, depth ≤ [MAX_DEPTH], one [counter] unit per node. */
    public fun walk(b: ByteArray, from: Int, to: Int, counter: WorkCounter): WalkStatus {
        fun go(start: Int, stop: Int, depth: Int): WalkStatus {
            if (depth > MAX_DEPTH) return WalkStatus.TOO_DEEP
            var p = start
            while (p < stop) {
                if (!counter.add()) return WalkStatus.BUDGET
                val t = header(b, p, stop) ?: return WalkStatus.MALFORMED
                if (t.constructed) {
                    val inner = go(t.valueStart, t.end, depth + 1)
                    if (inner != WalkStatus.OK) return inner
                }
                p = t.end
            }
            return if (p == stop) WalkStatus.OK else WalkStatus.MALFORMED
        }
        return go(from, to, 0)
    }

    /** Whole-array walk. */
    public fun walk(b: ByteArray, counter: WorkCounter): WalkStatus = walk(b, 0, b.size, counter)

    /** Direct children of a constructed [t] that already passed [walk]. */
    public fun children(b: ByteArray, t: Tlv): List<Tlv> {
        val out = mutableListOf<Tlv>()
        var p = t.valueStart
        while (p < t.end) {
            val c = header(b, p, t.end) ?: return out
            out += c
            p = c.end
        }
        return out
    }

    /** The content bytes of [t] (bounded: [t] already fits inside [b]). */
    public fun value(b: ByteArray, t: Tlv): ByteArray = b.copyOfRange(t.valueStart, t.end)

    /** A small INTEGER's value, or null if [t] is not an INTEGER of at most 8 content bytes. */
    public fun smallInt(b: ByteArray, t: Tlv): Long? {
        if (t.tag != INTEGER || t.length !in 1..8) return null
        return BigInteger(value(b, t)).toLong()
    }

    /** True if [t] is an OBJECT IDENTIFIER whose content equals [oidContent]. */
    public fun isOid(b: ByteArray, t: Tlv, oidContent: ByteArray): Boolean =
        t.tag == OID && t.length == oidContent.size && (0 until t.length).all { b[t.valueStart + it] == oidContent[it] }
}
