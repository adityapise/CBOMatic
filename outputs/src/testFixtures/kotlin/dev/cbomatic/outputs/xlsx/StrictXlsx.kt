package dev.cbomatic.outputs.xlsx

import java.io.ByteArrayInputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import javax.xml.parsers.DocumentBuilderFactory
import org.w3c.dom.Element

/**
 * Reads a workbook back the strict way: every entry STORED with a CRC that fits, every part well-formed XML without a
 * DTD, every part named in `[Content_Types].xml`, text cells only.
 */
public object StrictXlsx {
    private const val OVERRIDE = "Override"
    private val escape = Regex("_x([0-9A-Fa-f]{4})_")
    private val column = Regex("^([A-Z]+)([0-9]+)$")

    /** The entries of the file in order. */
    public fun parts(bytes: ByteArray): LinkedHashMap<String, ByteArray> {
        val out = LinkedHashMap<String, ByteArray>()
        ZipInputStream(ByteArrayInputStream(bytes)).use { zip ->
            while (true) {
                val e = zip.nextEntry ?: break
                check(e.method == ZipEntry.STORED) { "${e.name} is not stored" }
                // ZipInputStream checks the CRC at the end of a stored entry.
                check(out.put(e.name, zip.readBytes()) == null) { "${e.name} twice" }
            }
        }
        return out
    }

    /** Sheet name to rows, in workbook order. Every row holds its cells without gaps. */
    public fun sheets(bytes: ByteArray): LinkedHashMap<String, List<List<String>>> {
        val parts = parts(bytes)
        val xml = parts.mapValues { parse(it.value) }
        val declared = elements(xml.getValue("[Content_Types].xml"), OVERRIDE).map { it.getAttribute("PartName") }.toSet()
        for (name in parts.keys) if (!name.endsWith(".rels") && name != "[Content_Types].xml") check("/$name" in declared) { "$name has no content type" }
        val targets = elements(xml.getValue("xl/_rels/workbook.xml.rels"), "Relationship").associate { it.getAttribute("Id") to it.getAttribute("Target") }
        val out = LinkedHashMap<String, List<List<String>>>()
        for (sheet in elements(xml.getValue("xl/workbook.xml"), "sheet")) {
            val name = sheet.getAttribute("name")
            check(name.length <= 31) { "sheet name too long: $name" }
            out[name] = rows(xml.getValue("xl/" + targets.getValue(sheet.getAttribute("r:id"))))
        }
        return out
    }

    private fun rows(sheet: Element): List<List<String>> {
        check(elements(sheet, "f").isEmpty()) { "a formula" }
        return elements(sheet, "row").mapIndexed { r, row ->
            check(row.getAttribute("r") == "${r + 1}") { "row numbers must run" }
            elements(row, "c").mapIndexed { c, cell ->
                val (letters, number) = column.matchEntire(cell.getAttribute("r"))!!.destructured
                check(number.toInt() == r + 1 && letters.fold(0) { n, ch -> n * 26 + (ch - 'A' + 1) } == c + 1) { "cell ${cell.getAttribute("r")}" }
                check(cell.getAttribute("t") == "inlineStr") { "not a text cell" }
                val text = elements(cell, "t").single().textContent
                check(text.length <= 32_767 || escape.containsMatchIn(text)) { "cell over Excel's limit" }
                // Excel's own escape in cell text (ST_Xstring).
                escape.replace(text) { it.groupValues[1].toInt(16).toChar().toString() }.also { check(it.length <= 32_767) { "cell over Excel's limit" } }
            }
        }
    }

    private fun elements(parent: Element, tag: String): List<Element> {
        val list = parent.getElementsByTagName(tag)
        return (0 until list.length).map { list.item(it) as Element }
    }

    private fun parse(bytes: ByteArray): Element {
        val factory = DocumentBuilderFactory.newInstance()
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        return factory.newDocumentBuilder().parse(ByteArrayInputStream(bytes)).documentElement
    }
}
