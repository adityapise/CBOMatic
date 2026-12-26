package dev.cbomatic.analyzers.cert

import dev.cbomatic.api.WorkCounter
import java.util.Base64
import org.bouncycastle.asn1.ASN1InputStream
import org.bouncycastle.asn1.x509.Certificate

/** Limits for [CertParsing]; values come from `defaults.yaml` (§4.7, A.5), never from code. */
public data class CertLimits(
    /** `max-cert-bytes`: one DER certificate. */
    val maxCertBytes: Int,
    /** `certificates-per-entry`: certificates kept from one file. */
    val certificatesPerEntry: Int,
    /** `asn1-nodes-per-object`: TLV nodes walked per certificate. */
    val asn1NodesPerObject: Long,
)

/** What one file gave: DER certificates in file order and stable problem codes (no parser text, §11.4). */
public class CertParseResult(public val certificates: List<ByteArray>, public val problems: List<String>)

/**
 * Minimal certificate sniffing (§5.3 `<certificates src="@raw/…">`, §4.7; reused by P14a): a file is PEM (one or more
 * `CERTIFICATE` blocks) or DER (one or more concatenated certificates). Every DER object is checked with an own TLV
 * walk (strict lengths, depth 64, node budget) before Bouncy Castle reads it, and must decode as an X.509 certificate.
 * Bad objects are skipped with a code; the rest of the file is still read.
 */
public object CertParsing {
    public const val TOO_LARGE: String = "CERT-TOO-LARGE"
    public const val MALFORMED: String = "CERT-MALFORMED"
    public const val TOO_MANY: String = "CERT-TOO-MANY"
    public const val NOT_CERT: String = "CERT-NONE"

    private const val BEGIN = "-----BEGIN CERTIFICATE-----"
    private const val END = "-----END CERTIFICATE-----"
    private const val SEQUENCE = 0x30
    private const val MAX_DEPTH = 64

    /** Stands for a DER object above `max-cert-bytes` (compared by identity; never copied). */
    private val OVERSIZE = ByteArray(0)

    public fun parse(bytes: ByteArray, limits: CertLimits): CertParseResult {
        val text = String(bytes, Charsets.ISO_8859_1)
        val objects = if (BEGIN in text) pemBlocks(text) else derObjects(bytes, limits)
        val out = mutableListOf<ByteArray>()
        val problems = mutableListOf<String>()
        for (o in objects) {
            when {
                o == null -> problems += MALFORMED
                o === OVERSIZE || o.size > limits.maxCertBytes -> problems += TOO_LARGE
                out.size >= limits.certificatesPerEntry -> {
                    problems += TOO_MANY
                    break
                }
                !wellFormed(o, limits.asn1NodesPerObject) || !isCertificate(o) -> problems += MALFORMED
                else -> out += o
            }
        }
        if (out.isEmpty() && problems.isEmpty()) problems += NOT_CERT
        return CertParseResult(out, problems.distinct())
    }

    /** Base64 bodies of every `CERTIFICATE` block; null for a block that is not valid base64. */
    private fun pemBlocks(text: String): List<ByteArray?> {
        val out = mutableListOf<ByteArray?>()
        var from = 0
        while (true) {
            val start = text.indexOf(BEGIN, from).takeIf { it >= 0 } ?: break
            val end = text.indexOf(END, start + BEGIN.length).takeIf { it >= 0 } ?: break
            val body = text.substring(start + BEGIN.length, end).filterNot { it.isWhitespace() }
            out += try {
                Base64.getDecoder().decode(body)
            } catch (_: IllegalArgumentException) {
                null
            }
            from = end + END.length
        }
        return out
    }

    /** Concatenated top-level SEQUENCEs; a bad header ends the walk with one null. */
    private fun derObjects(b: ByteArray, limits: CertLimits): List<ByteArray?> {
        val out = mutableListOf<ByteArray?>()
        var pos = 0
        while (pos < b.size && out.size <= limits.certificatesPerEntry) {
            val h = header(b, pos, b.size)
            if (h == null || b[pos].toInt() and 0xff != SEQUENCE) {
                out += null
                break
            }
            val total = h.headerLen + h.length
            // Report size before copying: never allocate from a claimed length above the cap.
            out += if (total > limits.maxCertBytes) OVERSIZE else b.copyOfRange(pos, pos + total.toInt())
            pos += total.toInt()
        }
        return out
    }

    private class Header(val headerLen: Int, val length: Long)

    /** DER tag + definite length at [pos]; null if it does not fit before [end] (indefinite lengths are refused). */
    private fun header(b: ByteArray, pos: Int, end: Int): Header? {
        if (pos + 2 > end) return null
        if (b[pos].toInt() and 0x1f == 0x1f) return null // high tag numbers do not occur in certificates
        val first = b[pos + 1].toInt() and 0xff
        val (len, lenBytes) = when {
            first < 0x80 -> first.toLong() to 0
            first == 0x80 || first > 0x84 -> return null
            else -> {
                val n = first and 0x7f
                if (pos + 2 + n > end) return null
                var v = 0L
                for (i in 0 until n) v = (v shl 8) or (b[pos + 2 + i].toLong() and 0xff)
                v to n
            }
        }
        val headerLen = 2 + lenBytes
        if (len > end - pos - headerLen) return null
        return Header(headerLen, len)
    }

    /** Walks every TLV: lengths must nest exactly, depth ≤ 64, at most [nodes] nodes. */
    internal fun wellFormed(b: ByteArray, nodes: Long): Boolean {
        val counter = WorkCounter(nodes)
        fun walk(from: Int, to: Int, depth: Int): Boolean {
            if (depth > MAX_DEPTH) return false
            var p = from
            while (p < to) {
                if (!counter.add()) return false
                val h = header(b, p, to) ?: return false
                val start = p + h.headerLen
                val stop = start + h.length.toInt()
                val constructed = b[p].toInt() and 0x20 != 0
                if (constructed && !walk(start, stop, depth + 1)) return false
                p = stop
            }
            return p == to
        }
        return walk(0, b.size, 0)
    }

    private fun isCertificate(der: ByteArray): Boolean =
        bc { ASN1InputStream(der, true).use { Certificate.getInstance(it.readObject()) } } != null
}
