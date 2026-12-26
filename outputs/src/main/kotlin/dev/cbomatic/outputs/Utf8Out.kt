package dev.cbomatic.outputs

import java.io.ByteArrayOutputStream
import java.io.OutputStream

/**
 * How the writers produce files: piece by piece as UTF-8 text into a stream, so that an inventory at the A.5 caps is
 * written within the parent's 512 MB heap (§4.4). The stream belongs to the caller and is not closed here.
 */
internal object Utf8Out {
    /** Writes the text that [content] appends to [out] as UTF-8. */
    fun write(out: OutputStream, content: (Appendable) -> Unit) {
        val writer = out.bufferedWriter(Charsets.UTF_8)
        content(writer)
        writer.flush()
    }

    /** The bytes that [content] writes, for callers that want a whole (small) file. */
    fun bytes(content: (OutputStream) -> Unit): ByteArray = ByteArrayOutputStream().also(content).toByteArray()
}
