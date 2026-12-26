package dev.cbomatic.outputs.html

import org.w3c.dom.Document
import org.w3c.dom.Element
import org.xml.sax.ErrorHandler
import org.xml.sax.InputSource
import org.xml.sax.SAXParseException
import java.io.StringReader
import java.util.Locale
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * The strict HTML check of A.10 / §10 item 7 for every HTML output. The page is parsed with the JDK XML parser
 * (well-formedness is required: any stray tag or attribute from input breaks the parse or shows up as an element);
 * DTD loading and external entities are off. It fails on any element outside a small allowlist (so on script, a,
 * img, link, iframe, form, object, embed, svg, base, …), on any attribute outside a small allowlist (so on every
 * `on*` attribute, href, src, action, style), and checks the head: `<meta charset>` first, the CSP `<meta>` second,
 * exactly one `<style>` with the print rule and no `url(` or `@import`.
 */
object StrictHtml {
    private val ALLOWED_ELEMENTS = setOf(
        "html", "head", "meta", "title", "style", "body", "section", "div", "h1", "h2", "h3", "p", "ul", "ol", "li",
        "table", "thead", "tbody", "tr", "th", "td", "code", "strong",
    )
    private val ALLOWED_ATTRIBUTES = setOf("lang", "charset", "http-equiv", "content", "id", "class")

    /**
     * Tokens that must never appear in the file bytes (P19b acceptance list plus the other A.10 elements; the CSP text
     * contains `src ` but never `src=`). Inert text such as `javascript:` without an attribute is allowed.
     */
    private val FORBIDDEN_TOKENS = listOf("<script", "<a ", "href=", "<img", "src=", "url(", "<iframe", "<form", "<link")

    private const val PRINT_RULE = "@media print { section { break-before: page; } }"

    /** Parses [html] strictly and runs every check; returns the DOM for further assertions. */
    fun check(html: String): Document {
        assertFalse(html.startsWith("\uFEFF"), "no BOM")
        assertFalse(html.contains('\r'), "LF line ends only")
        val lower = html.lowercase(Locale.ROOT)
        FORBIDDEN_TOKENS.forEach { assertFalse(lower.contains(it), "forbidden token '$it' in the file") }
        val doc = parse(html)
        walk(doc.documentElement)
        head(doc)
        return doc
    }

    fun parse(html: String): Document {
        val f = DocumentBuilderFactory.newInstance()
        f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
        f.setFeature("http://xml.org/sax/features/external-general-entities", false)
        f.setFeature("http://xml.org/sax/features/external-parameter-entities", false)
        f.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false)
        f.isXIncludeAware = false
        f.isExpandEntityReferences = false
        f.isNamespaceAware = false
        val b = f.newDocumentBuilder()
        b.setErrorHandler(object : ErrorHandler {
            override fun warning(e: SAXParseException) = Unit
            override fun error(e: SAXParseException) = throw e
            override fun fatalError(e: SAXParseException) = throw e
        })
        return try {
            b.parse(InputSource(StringReader(html)))
        } catch (e: SAXParseException) {
            fail("not well-formed at line ${e.lineNumber}: ${e.message}")
        }
    }

    /** Element children of [e]. */
    fun children(e: Element): List<Element> =
        (0 until e.childNodes.length).map { e.childNodes.item(it) }.filterIsInstance<Element>()

    /** Every element named [tag] in document order. */
    fun all(doc: Document, tag: String): List<Element> {
        val nl = doc.getElementsByTagName(tag)
        return (0 until nl.length).map { nl.item(it) as Element }
    }

    /** Every row of a table has the width of the table's first row; returns the number of tables. */
    fun tables(doc: Document): Int {
        val tables = all(doc, "table")
        tables.forEach { t ->
            val rows = t.getElementsByTagName("tr")
            val widths = (0 until rows.length).map { children(rows.item(it) as Element).size }
            assertEquals(1, widths.distinct().size, "table rows have one width: $widths")
        }
        return tables.size
    }

    private fun walk(e: Element) {
        val name = e.tagName.lowercase(Locale.ROOT)
        assertTrue(name in ALLOWED_ELEMENTS, "element <$name> is not allowed")
        val attrs = e.attributes
        for (i in 0 until attrs.length) {
            val a = attrs.item(i).nodeName.lowercase(Locale.ROOT)
            assertFalse(a.startsWith("on"), "on* attribute $a on <$name>")
            assertTrue(a in ALLOWED_ATTRIBUTES, "attribute $a on <$name> is not allowed")
        }
        children(e).forEach { walk(it) }
    }

    private fun head(doc: Document) {
        val html = doc.documentElement
        assertEquals("html", html.tagName)
        val (head, body) = children(html).also { assertEquals(listOf("head", "body"), it.map { e -> e.tagName }) }
        val h = children(head)
        assertEquals("meta", h[0].tagName)
        assertEquals("utf-8", h[0].getAttribute("charset"), "first element in <head> is <meta charset=\"utf-8\">")
        assertEquals("meta", h[1].tagName)
        assertEquals("Content-Security-Policy", h[1].getAttribute("http-equiv"), "CSP <meta> follows the charset")
        assertEquals(
            "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; font-src 'none'; base-uri 'none'; form-action 'none'",
            h[1].getAttribute("content"),
        )
        val styles = all(doc, "style")
        assertEquals(1, styles.size, "exactly one <style>")
        assertEquals(head, styles[0].parentNode)
        val css = styles[0].textContent
        assertTrue(css.contains(PRINT_RULE), "print rule present")
        assertFalse(css.contains("url(") || css.contains("@import"), "no external assets in CSS")
        assertTrue(all(doc, "meta").all { it.parentNode == head })
        assertTrue(children(body).isNotEmpty())
    }
}
