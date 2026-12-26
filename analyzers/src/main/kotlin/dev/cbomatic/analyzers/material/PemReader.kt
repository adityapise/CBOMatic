package dev.cbomatic.analyzers.material

import java.util.Base64

/**
 * One PEM block. [body] is the decoded content, or null when it is not valid base64, too long, or encrypted with a
 * legacy OpenSSL `Proc-Type: 4,ENCRYPTED` header (then [encrypted] is true and nothing is decoded).
 */
public class PemBlock(public val label: String, public val index: Int, public val body: ByteArray?, public val encrypted: Boolean, public val tooLong: Boolean)

/**
 * Finds `-----BEGIN <label>-----` … `-----END <label>-----` blocks in any file (§5.5: PEM blocks incl. encrypted private
 * keys). The body may carry RFC 1421 headers, whitespace and the JSON/Java escapes `\n`, `\r` and `\/` (keys pasted
 * into config files). A body longer than [maxBodyChars] is not decoded. At most [maxBlocks] blocks are returned.
 */
public object PemReader {
    private const val DASHES = "-----"
    private const val BEGIN = "-----BEGIN "
    private const val END = "-----END "
    private const val MAX_LABEL = 64
    private const val PROC_TYPE = "Proc-Type:"
    private const val ENCRYPTED = "ENCRYPTED"

    /** True if [text] (ISO-8859-1 view of the file) contains a PEM begin line. */
    public fun hasPem(text: String): Boolean = text.contains(BEGIN)

    public fun read(text: String, maxBodyChars: Int, maxBlocks: Int): List<PemBlock> {
        val out = mutableListOf<PemBlock>()
        var from = 0
        while (out.size < maxBlocks) {
            val b = text.indexOf(BEGIN, from).takeIf { it >= 0 } ?: break
            val labelStart = b + BEGIN.length
            val labelEnd = text.indexOf(DASHES, labelStart)
            val label = if (labelEnd < 0 || labelEnd - labelStart > MAX_LABEL) "" else text.substring(labelStart, labelEnd)
            if (label.isEmpty() || !label.all { it in 'A'..'Z' || it in '0'..'9' || it == ' ' || it == '#' }) {
                from = labelStart
                continue
            }
            val bodyStart = labelEnd + DASHES.length
            val endLine = "$END$label$DASHES"
            val e = text.indexOf(endLine, bodyStart).takeIf { it >= 0 } ?: break
            out += block(label, out.size + 1, text.substring(bodyStart, e), maxBodyChars)
            from = e + endLine.length
        }
        return out
    }

    private fun block(label: String, index: Int, raw: String, maxBodyChars: Int): PemBlock {
        if (raw.length > maxBodyChars) return PemBlock(label, index, null, encrypted = false, tooLong = true)
        val lines = raw.replace("\\r", "\n").replace("\\n", "\n").replace("\\/", "/").split('\n', '\r')
        // RFC 1421 headers ("Name: value") come first; a legacy encrypted key says so in Proc-Type.
        val encrypted = lines.any { it.trim().startsWith(PROC_TYPE) && it.contains(ENCRYPTED) }
        if (encrypted) return PemBlock(label, index, null, encrypted = true, tooLong = false)
        val body = lines.filterNot { ':' in it }.joinToString("") { line -> line.filterNot { it.isWhitespace() } }
        val decoded = try {
            Base64.getDecoder().decode(body)
        } catch (_: IllegalArgumentException) {
            null
        }
        return PemBlock(label, index, decoded?.takeIf { it.isNotEmpty() }, encrypted = false, tooLong = false)
    }
}
