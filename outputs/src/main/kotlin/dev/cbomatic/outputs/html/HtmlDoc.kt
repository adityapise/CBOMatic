package dev.cbomatic.outputs.html

import dev.cbomatic.outputs.sanitise.Sanitiser

/**
 * A static HTML page that follows the A.10 HTML rules (`submission.html`, `report.html`):
 * `<meta charset>` first in `<head>`, then the strict CSP `<meta>`; one inline `<style>` with the print rule; no
 * script, link, image, iframe, form or `on*` attribute; no external assets. The markup is also well-formed XML so a
 * strict parser can check it (HtmlHostileTest). UTF-8 without BOM, `\n` line ends.
 *
 * Methods taking `inline` HTML expect text already escaped by the caller (Sanitiser or [own]); ids and class names
 * are CBOMatic constants (checked against [SAFE_NAME]). Everything goes straight to [sb]; [finish] completes the page.
 */
internal class HtmlDoc(plainTitle: String, private val sb: Appendable) {
    private var inSection = false

    init {
        sb.append("<!DOCTYPE html>\n")
        sb.append("<html lang=\"en\">\n")
        sb.append("<head>\n")
        sb.append("<meta charset=\"utf-8\"/>\n")
        sb.append("<meta http-equiv=\"Content-Security-Policy\" content=\"").append(CSP).append("\"/>\n")
        sb.append("<title>").append(Sanitiser.htmlText(plainTitle)).append("</title>\n")
        sb.append("<style>\n").append(CSS).append("</style>\n")
        sb.append("</head>\n")
        sb.append("<body>\n")
    }

    /** Starts a `<section>` (each one begins a new printed page) and closes the previous one. */
    fun section(id: String) {
        closeSection()
        sb.append("<section id=\"").append(name(id)).append("\">\n")
        inSection = true
    }

    fun heading(level: Int, inline: String, id: String? = null) {
        require(level in 1..3) { "heading level $level" }
        sb.append("<h$level")
        if (id != null) sb.append(" id=\"").append(name(id)).append('"')
        sb.append('>').append(inline).append("</h$level>\n")
    }

    fun p(inline: String, cssClass: String? = null) {
        sb.append("<p")
        if (cssClass != null) sb.append(" class=\"").append(name(cssClass)).append('"')
        sb.append('>').append(inline).append("</p>\n")
    }

    /** A list; [items] is read once, and an empty list writes nothing. */
    fun list(items: Sequence<String>, ordered: Boolean = false) {
        val each = items.iterator()
        if (!each.hasNext()) return
        val tag = if (ordered) "ol" else "ul"
        sb.append('<').append(tag).append(">\n")
        each.forEach { sb.append("<li>").append(it).append("</li>\n") }
        sb.append("</").append(tag).append(">\n")
    }

    /** A table; [header] cells are inline HTML too; an empty [header] writes no `<thead>`. */
    fun table(header: List<String>, rows: Sequence<List<String>>, cssClass: String? = null) {
        sb.append("<table")
        if (cssClass != null) sb.append(" class=\"").append(name(cssClass)).append('"')
        sb.append(">\n")
        if (header.isNotEmpty()) {
            sb.append("<thead><tr>")
            header.forEach { sb.append("<th>").append(it).append("</th>") }
            sb.append("</tr></thead>\n")
        }
        sb.append("<tbody>\n")
        rows.forEach { row ->
            sb.append("<tr>")
            row.forEach { sb.append("<td>").append(it).append("</td>") }
            sb.append("</tr>\n")
        }
        sb.append("</tbody>\n</table>\n")
    }

    /** Opens a `<div>` with [cssClasses]; close it with [closeDiv]. */
    fun openDiv(vararg cssClasses: String) {
        sb.append("<div class=\"").append(cssClasses.joinToString(" ") { name(it) }).append("\">\n")
    }

    fun closeDiv() {
        sb.append("</div>\n")
    }

    fun finish() {
        closeSection()
        sb.append("</body>\n</html>\n")
    }

    private fun closeSection() {
        if (inSection) sb.append("</section>\n")
        inSection = false
    }

    private fun name(n: String): String {
        require(SAFE_NAME.matches(n)) { "not a CBOMatic id/class: $n" }
        return n
    }

    companion object {
        /** A.10 Content-Security-Policy, verbatim. */
        const val CSP: String =
            "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; font-src 'none'; base-uri 'none'; form-action 'none'"

        private val SAFE_NAME = Regex("[a-z][a-z0-9-]*")

        /** The one inline stylesheet; contains the A.10 print rule verbatim. No `url(`, no `@import`. */
        val CSS: String = """
            |body { font-family: sans-serif; font-size: 10pt; color: #000; background: #fff; margin: 1.5em; }
            |h1 { font-size: 16pt; } h2 { font-size: 13pt; } h3 { font-size: 11pt; }
            |table { border-collapse: collapse; width: 100%; margin: 0.5em 0; }
            |th, td { border: 1px solid #888; padding: 2px 4px; text-align: left; vertical-align: top; overflow-wrap: anywhere; }
            |th { background: #eee; }
            |code { font-family: monospace; overflow-wrap: anywhere; }
            |.banner { font-weight: bold; border: 1px solid #888; padding: 0.3em; }
            |.coverage { border: 3px solid #2e7d32; padding: 0.5em; margin: 0.5em 0; }
            |.coverage.not-full { border-color: #c62828; background: #fdecea; color: #b71c1c; }
            |.sign td { height: 3em; }
            |.sign td:first-child { width: 30%; }
            |* { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
            |@page { margin: 12mm; }
            |@media print { section { break-before: page; } }
            |@media print { section:first-of-type { break-before: auto; } }
            |
        """.trimMargin()

        /** CBOMatic's own text: escaped; text between a pair of backticks becomes `<code>`. */
        fun own(text: String): String {
            val parts = text.split('`')
            val sb = StringBuilder()
            parts.forEachIndexed { i, part ->
                val escaped = Sanitiser.htmlComposed(part)
                when {
                    i % 2 == 0 -> sb.append(escaped)
                    i == parts.lastIndex -> sb.append('`').append(escaped)
                    else -> sb.append("<code>").append(escaped).append("</code>")
                }
            }
            return sb.toString()
        }

        /** An input-derived value as inline code. */
        fun code(v: String): String = "<code>${Sanitiser.htmlText(v)}</code>"
    }
}
