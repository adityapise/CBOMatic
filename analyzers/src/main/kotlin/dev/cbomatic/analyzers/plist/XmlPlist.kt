package dev.cbomatic.analyzers.plist

import java.io.StringReader
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.time.DateTimeException
import java.time.Instant
import java.util.Base64
import javax.xml.stream.XMLInputFactory
import javax.xml.stream.XMLStreamConstants
import javax.xml.stream.XMLStreamException
import javax.xml.stream.XMLStreamReader

/**
 * The XML format, read with the JDK's own reader as UTF-8: a file that declares another encoding than UTF-8 or
 * US-ASCII is not read. The one DOCTYPE that Apple's tools write is cut out before the reader sees the text; every
 * other DOCTYPE is refused. So no DTD is read, no entity is defined and nothing is loaded.
 */
internal class XmlPlist(private val limits: PlistLimits, private val budget: Budget) {
    /** A dictionary or array that is still open. */
    private class Open(val dictionary: Boolean) {
        val entries = LinkedHashMap<String, PValue>()
        val items = ArrayList<PValue>()
        var key: String? = null

        fun value(): PValue = if (dictionary) PValue.Dict(entries) else PValue.Items(items)
    }

    private var values = 0L

    fun read(bytes: ByteArray): PValue {
        val decoded = decode(bytes)
        checkEncoding(decoded)
        val text = withoutDoctype(decoded)
        val factory = XMLInputFactory.newDefaultFactory()
        // A property list has no namespaces: without this a prefixed name passes for the name after the colon.
        factory.setProperty(XMLInputFactory.IS_NAMESPACE_AWARE, false)
        factory.setProperty(XMLInputFactory.SUPPORT_DTD, false)
        factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false)
        return try {
            document(factory.createXMLStreamReader(StringReader(text)))
        } catch (e: Stop) {
            throw e
        } catch (_: XMLStreamException) {
            stop(PlistError.MALFORMED)
        } catch (_: RuntimeException) {
            stop(PlistError.MALFORMED) // the JDK reader throws unchecked exceptions on some damaged files
        }
    }

    private fun decode(bytes: ByteArray): String = try {
        Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString().removePrefix("\uFEFF")
    } catch (_: CharacterCodingException) {
        stop(PlistError.MALFORMED)
    }

    /** iOS obeys the declared encoding; the text here is always UTF-8. */
    private fun checkEncoding(text: String) {
        if (!text.startsWith("<?xml")) return
        val end = text.indexOf("?>")
        if (end < 0) stop(PlistError.MALFORMED)
        val name = ENCODING.find(text.substring(0, end))?.groupValues?.get(1) ?: return
        if (!name.equals("UTF-8", ignoreCase = true) && !name.equals("US-ASCII", ignoreCase = true)) {
            stop(PlistError.UNSUPPORTED)
        }
    }

    private fun withoutDoctype(text: String): String {
        var i = 0
        while (true) {
            while (i < text.length && text[i] in " \t\r\n") i++
            val end = when {
                text.startsWith("<?", i) -> "?>"
                text.startsWith("<!--", i) -> "-->"
                else -> break
            }
            val found = text.indexOf(end, i + 2)
            if (found < 0) stop(PlistError.MALFORMED)
            i = found + end.length
        }
        if (!text.startsWith("<!DOCTYPE", i)) return text
        val apple = APPLE_DOCTYPE.matchAt(text, i) ?: stop(PlistError.DOCTYPE)
        return text.removeRange(apple.range)
    }

    /** The next start or end of an element, or null at the end; only blank text may lie before it. */
    private fun tag(r: XMLStreamReader): Int? {
        while (r.hasNext()) {
            when (val event = r.next()) {
                XMLStreamConstants.START_ELEMENT -> {
                    // Only the root has one, its version. Namespace declarations count as attributes here.
                    if (r.attributeCount > MAX_ATTRIBUTES) stop(PlistError.MALFORMED)
                    return event
                }
                XMLStreamConstants.END_ELEMENT -> return event
                XMLStreamConstants.CHARACTERS, XMLStreamConstants.CDATA, XMLStreamConstants.SPACE ->
                    if (!r.isWhiteSpace) stop(PlistError.MALFORMED)
                XMLStreamConstants.DTD -> stop(PlistError.DOCTYPE)
                XMLStreamConstants.ENTITY_REFERENCE -> stop(PlistError.MALFORMED)
                else -> Unit // comments, processing instructions, the end of the document
            }
        }
        return null
    }

    private fun document(r: XMLStreamReader): PValue {
        if (tag(r) != XMLStreamConstants.START_ELEMENT || r.localName != "plist") stop(PlistError.MALFORMED)
        val open = ArrayList<Open>()
        var root: PValue? = null

        fun put(value: PValue) {
            val parent = open.lastOrNull()
            when {
                parent == null -> if (root == null) root = value else stop(PlistError.MALFORMED)
                parent.dictionary -> {
                    val key = parent.key ?: stop(PlistError.MALFORMED)
                    parent.entries[key] = if (key in parent.entries) PValue.Twice else value
                    parent.key = null
                }
                else -> parent.items.add(value)
            }
        }

        while (true) {
            val event = tag(r) ?: stop(PlistError.MALFORMED)
            if (event == XMLStreamConstants.END_ELEMENT) {
                // A leaf's end is taken with its text, so this is the end of a container or of the list.
                val done = open.removeLastOrNull() ?: break
                if (done.key != null) stop(PlistError.MALFORMED)
                put(done.value())
                continue
            }
            val name = r.localName
            val parent = open.lastOrNull()
            if (name == "key") {
                if (parent == null || !parent.dictionary || parent.key != null) stop(PlistError.MALFORMED)
                parent.key = text(r)
                continue
            }
            if (parent != null && parent.dictionary && parent.key == null) stop(PlistError.MALFORMED)
            if (open.size + 1 > limits.maxDepth) stop(PlistError.TOO_DEEP)
            if (++values > limits.maxValues) stop(PlistError.TOO_MANY_VALUES)
            budget.charge(1)
            if (name == "dict" || name == "array") open.add(Open(name == "dict")) else put(leaf(r, name))
        }
        if (tag(r) != null) stop(PlistError.MALFORMED)
        return root ?: stop(PlistError.MALFORMED)
    }

    /** The text of the element the reader stands on; the reader moves to its end. */
    private fun text(r: XMLStreamReader): String {
        val out = StringBuilder()
        while (r.hasNext()) {
            when (r.next()) {
                XMLStreamConstants.END_ELEMENT -> return out.toString().also { budget.charge(1L + it.length) }
                XMLStreamConstants.CHARACTERS, XMLStreamConstants.CDATA, XMLStreamConstants.SPACE -> out.append(r.text)
                XMLStreamConstants.COMMENT, XMLStreamConstants.PROCESSING_INSTRUCTION -> Unit
                else -> stop(PlistError.MALFORMED)
            }
        }
        stop(PlistError.MALFORMED)
    }

    private fun leaf(r: XMLStreamReader, name: String): PValue {
        val text = text(r)
        return when (name) {
            "string" -> PValue.Text(text)
            "true", "false" -> if (text.isBlank()) PValue.Bool(name == "true") else stop(PlistError.MALFORMED)
            "integer" -> PValue.Whole(integer(text.trim()))
            "real" -> PValue.Real(text.trim().toDoubleOrNull() ?: stop(PlistError.MALFORMED))
            "date" -> PValue.Date(date(text.trim()))
            "data" -> PValue.Data(base64(text))
            else -> stop(PlistError.MALFORMED)
        }
    }

    private fun integer(text: String): BigInteger = when {
        DECIMAL.matches(text) -> BigInteger(text)
        HEX.matches(text) -> BigInteger(text.substring(2), 16)
        else -> stop(PlistError.MALFORMED)
    }

    private fun date(text: String): Double = try {
        val at = Instant.parse(text)
        (at.epochSecond - SECONDS_TO_2001) + at.nano / 1e9
    } catch (_: DateTimeException) {
        stop(PlistError.MALFORMED)
    }

    private fun base64(text: String): ByteArray = try {
        Base64.getDecoder().decode(text.filterNot { it in " \t\r\n" })
    } catch (_: IllegalArgumentException) {
        stop(PlistError.MALFORMED)
    }

    private companion object {
        val APPLE_DOCTYPE = Regex(
            """<!DOCTYPE\s+plist\s+PUBLIC\s+"-//Apple(?: Computer)?//DTD PLIST 1\.0//EN"\s+""" +
                """"https?://www\.apple\.com/DTDs/PropertyList-1\.0\.dtd"\s*>""",
        )
        const val MAX_ATTRIBUTES = 8
        val ENCODING = Regex("""\sencoding\s*=\s*["']([^"']*)["']""")
        val DECIMAL = Regex("[+-]?[0-9]{1,40}")
        val HEX = Regex("0[xX][0-9a-fA-F]{1,32}")
        const val SECONDS_TO_2001 = 978_307_200L
    }
}
