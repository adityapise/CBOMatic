package dev.cbomatic.analyzers.library

import java.io.ByteArrayInputStream
import javax.xml.stream.XMLInputFactory
import javax.xml.stream.XMLStreamConstants
import javax.xml.stream.XMLStreamException
import javax.xml.stream.XMLStreamReader

/**
 * The plain-text XML of an AAR (manifest, resource values), which is a stranger's file: no DTD is read, no external
 * entity is resolved, and a document with a DOCTYPE is refused. The JDK's own reader, never one found on the class path.
 */
internal object TextXml {
    /** Calls [element] for every start element; false when the document is not well formed or declares a DTD. */
    fun read(bytes: ByteArray, element: (XMLStreamReader) -> Unit): Boolean {
        val factory = XMLInputFactory.newDefaultFactory()
        factory.setProperty(XMLInputFactory.SUPPORT_DTD, false)
        factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false)
        return try {
            val r = factory.createXMLStreamReader(ByteArrayInputStream(bytes))
            while (r.hasNext()) {
                when (r.next()) {
                    XMLStreamConstants.DTD -> return false
                    XMLStreamConstants.START_ELEMENT -> element(r)
                }
            }
            true
        } catch (_: XMLStreamException) {
            false
        } catch (_: RuntimeException) {
            false // the JDK reader throws unchecked exceptions on some damaged encodings
        }
    }

    /** The text inside the element the reader stands on, markup inside it left out; the reader moves to its end. */
    fun text(r: XMLStreamReader): String {
        val out = StringBuilder()
        var depth = 1
        while (depth > 0 && r.hasNext()) {
            when (r.next()) {
                XMLStreamConstants.START_ELEMENT -> depth++
                XMLStreamConstants.END_ELEMENT -> depth--
                XMLStreamConstants.CHARACTERS, XMLStreamConstants.CDATA, XMLStreamConstants.SPACE -> out.append(r.text)
            }
        }
        return out.toString()
    }

    fun attribute(r: XMLStreamReader, name: String): String? =
        (0 until r.attributeCount).firstOrNull { r.getAttributeLocalName(it) == name }?.let { r.getAttributeValue(it) }
}
