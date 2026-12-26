package dev.cbomatic.outputs.html

import dev.cbomatic.outputs.Utf8Out
import dev.cbomatic.outputs.csv.OutputContext
import dev.cbomatic.outputs.report.ReportBody
import dev.cbomatic.outputs.report.ReportMarkup
import dev.cbomatic.outputs.sanitise.Sanitiser
import java.io.OutputStream

/**
 * `internal/report.html` (DESIGN §8.8, cut item 7): the content of `report.md` ([ReportBody]) as one static HTML page
 * under the A.10 HTML rules ([HtmlDoc]). Same sections, order and ids as `report.md`. Separable: removing this object
 * and its format in DefaultOutputSuite removes the file and nothing else.
 */
public object ReportHtml {
    public const val PATH: String = "internal/report.html"

    /** Writes the file to [out], section by section. */
    public fun write(ctx: OutputContext, out: OutputStream): Unit = Utf8Out.write(out) { ReportBody(ctx, HtmlMarkup(it)).render() }

    public fun write(ctx: OutputContext): ByteArray = Utf8Out.bytes { write(ctx, it) }

    public fun text(ctx: OutputContext): String = buildString { ReportBody(ctx, HtmlMarkup(this)).render() }
}

/** [ReportMarkup] for HTML, written to [out]: input values as escaped `<code>`, rule-pack texts as escaped, defanged prose. */
internal class HtmlMarkup(private val out: Appendable) : ReportMarkup {
    private var doc: HtmlDoc? = null

    private val d: HtmlDoc get() = checkNotNull(doc) { "begin() first" }

    override fun code(v: String): String = HtmlDoc.code(v)

    override fun cell(v: String): String = HtmlDoc.code(v)

    override fun prose(v: String): String = Sanitiser.htmlProse(v)

    override fun own(text: String): String = HtmlDoc.own(text)

    override fun begin(coverage: String, title: String, plainTitle: String) {
        val doc = HtmlDoc(plainTitle, out)
        this.doc = doc
        doc.p(own(coverage), "banner")
        doc.heading(1, title)
    }

    override fun h2(id: String, title: String) {
        d.section(id)
        d.heading(2, title)
    }

    override fun h3(id: String, title: String) = d.heading(3, title, id)

    override fun para(inline: String) = d.p(inline)

    override fun gap() = Unit

    override fun bullets(items: Sequence<String>) = d.list(items)

    override fun numbered(items: List<String>) = d.list(items.asSequence(), ordered = true)

    override fun table(header: List<String>, rows: List<List<String>>) = d.table(header.map { own(it) }, rows.asSequence())

    override fun fixedText(text: String) {
        val items = mutableListOf<String>()
        fun flush() {
            d.list(items.asSequence())
            items.clear()
        }
        text.split('\n').forEach { line ->
            when {
                line.startsWith("- ") -> items += own(line.removePrefix("- "))
                line.isBlank() -> flush()
                else -> {
                    flush()
                    d.p(own(line))
                }
            }
        }
        flush()
    }

    override fun end() = d.finish()
}
