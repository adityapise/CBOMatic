package dev.cbomatic.outputs.report

import dev.cbomatic.outputs.sanitise.Sanitiser

/**
 * The markup primitives the report body ([ReportBody]) is written in, so `report.md` and `report.html` share one
 * content source (A.10: same sections, same order). Inline strings handed to [para], [bullets], [table] cells and
 * headings are already formatted with [code], [cell], [prose] or [own].
 */
internal interface ReportMarkup {
    /** An input-derived value in running text. */
    fun code(v: String): String

    /** An input-derived value in a table cell. */
    fun cell(v: String): String

    /** A rule-pack text (message, what to do, sources), which a custom `--policy` pack can supply. */
    fun prose(v: String): String

    /** CBOMatic's own fixed text; backtick pairs mark code. */
    fun own(text: String): String

    /** The coverage line (all CBOMatic text) and the document title ([plainTitle]: raw, input-derived, for `<title>`). */
    fun begin(coverage: String, title: String, plainTitle: String)

    fun h2(id: String, title: String)

    fun h3(id: String, title: String)

    fun para(inline: String)

    /** A blank line in Markdown; nothing in HTML. */
    fun gap()

    /** A list; [items] is read once and nothing is written when it is empty. */
    fun bullets(items: Sequence<String>)

    fun bullets(items: List<String>): Unit = bullets(items.asSequence())

    fun numbered(items: List<String>)

    /** [header] is CBOMatic's own text; rows are formatted cells. */
    fun table(header: List<String>, rows: List<List<String>>)

    /** A fixed multi-line own text (paragraph lines and `- ` list lines), e.g. "Method and limits". */
    fun fixedText(text: String)

    fun end()
}

/** The Markdown markup of `report.md` (§11.2 Markdown row), written to [out]. Produces exactly the P19a layout. */
internal class MarkdownMarkup(private val out: Appendable) : ReportMarkup {
    override fun code(v: String): String = Sanitiser.markdownCode(v)

    override fun cell(v: String): String = Sanitiser.markdownCode(v, inTable = true)

    override fun prose(v: String): String = Sanitiser.markdownProse(v)

    override fun own(text: String): String = text

    override fun begin(coverage: String, title: String, plainTitle: String) {
        line("> $coverage")
        line("")
        line("# $title")
    }

    override fun h2(id: String, title: String) {
        line("")
        line("## $title")
        line("")
    }

    override fun h3(id: String, title: String) {
        line("")
        line("### $title")
        line("")
    }

    override fun para(inline: String) = line(inline)

    override fun gap() = line("")

    override fun bullets(items: Sequence<String>) = items.forEach { line("- $it") }

    override fun numbered(items: List<String>) = items.forEachIndexed { i, s -> line("${i + 1}. $s") }

    override fun table(header: List<String>, rows: List<List<String>>) {
        line(header.joinToString(" | ", "| ", " |"))
        line("|" + "---|".repeat(header.size))
        rows.forEach { line(it.joinToString(" | ", "| ", " |")) }
    }

    override fun fixedText(text: String) = line(text)

    override fun end() = Unit

    private fun line(s: String) {
        out.append(s).append('\n')
    }
}
