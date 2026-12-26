package dev.cbomatic.outputs.html

import org.w3c.dom.Document
import org.w3c.dom.Element
import org.w3c.dom.Node

/** The [StrictHtml] check (test fixtures, shared with `:cli`) and the DOM helpers of the HTML writer tests. */
object HtmlCheck {
    /** Parses [html] strictly and runs every check; returns the DOM for further assertions. */
    fun check(html: String): Document = StrictHtml.check(html)

    fun parse(html: String): Document = StrictHtml.parse(html)

    /** Element children of [e]. */
    fun children(e: Element): List<Element> = StrictHtml.children(e)

    /** Every element named [tag] in document order. */
    fun all(doc: Document, tag: String): List<Element> = StrictHtml.all(doc, tag)

    /** Text content with whitespace runs collapsed. */
    fun text(n: Node): String = n.textContent.replace(Regex("\\s+"), " ").trim()
}
