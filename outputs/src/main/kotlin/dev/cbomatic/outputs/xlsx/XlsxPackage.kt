package dev.cbomatic.outputs.xlsx

import dev.cbomatic.outputs.Utf8Out
import dev.cbomatic.outputs.sanitise.Sanitiser
import java.io.OutputStream
import java.time.LocalDateTime
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/** One sheet: its tab name and its rows, which [rows] must give in the same way every time it is called. */
internal class XlsxSheet(val name: String, val rows: () -> Sequence<List<String>>)

/**
 * The smallest Office Open XML workbook: text cells only (`inlineStr`), no formulas, no shared strings, no styles.
 * Entries are STORED with one fixed time, because compressed bytes can differ between Java versions. A stored entry
 * needs its CRC and size first, so every part is produced twice and no sheet is held in memory.
 */
internal object XlsxPackage {
    private const val HEAD = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
    private const val MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    private const val OFFICE_RELATIONSHIPS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    private const val PACKAGE = "http://schemas.openxmlformats.org/package/2006"
    private const val SPREADSHEET_TYPE = "application/vnd.openxmlformats-officedocument.spreadsheetml"
    private const val LETTERS = 26

    /** Excel does not wrap text by itself; wide columns keep short values readable. */
    private const val COLUMNS = "<cols><col min=\"1\" max=\"64\" width=\"30\" customWidth=\"1\"/></cols>"

    /** No time of the run goes into the file (§8.10). Not 1 January 1980: Java adds an extra field for that value. */
    private val ENTRY_TIME = LocalDateTime.of(1980, 1, 2, 0, 0)

    /** Writes the workbook to [out], which is left open. */
    fun write(out: OutputStream, sheets: List<XlsxSheet>) {
        val zip = ZipOutputStream(out)
        part(zip, "[Content_Types].xml") { contentTypes(it, sheets.size) }
        part(zip, "_rels/.rels") { it.append(rootRelationships()) }
        part(zip, "docProps/core.xml") { it.append(core()) }
        part(zip, "xl/workbook.xml") { workbook(it, sheets) }
        part(zip, "xl/_rels/workbook.xml.rels") { workbookRelationships(it, sheets.size) }
        sheets.forEachIndexed { i, sheet -> part(zip, "xl/worksheets/sheet${i + 1}.xml") { worksheet(it, sheet.rows()) } }
        zip.finish()
        zip.flush()
    }

    private fun part(zip: ZipOutputStream, name: String, content: (Appendable) -> Unit) {
        val measure = Measure()
        Utf8Out.write(measure, content)
        val entry = ZipEntry(name)
        entry.method = ZipEntry.STORED
        entry.size = measure.size
        entry.compressedSize = measure.size
        entry.crc = measure.crc.value
        entry.setTimeLocal(ENTRY_TIME)
        zip.putNextEntry(entry)
        Utf8Out.write(zip, content)
        zip.closeEntry()
    }

    /** The first pass: counts the bytes and their CRC. */
    private class Measure : OutputStream() {
        val crc = CRC32()
        var size = 0L
            private set

        override fun write(b: Int) {
            crc.update(b)
            size++
        }

        override fun write(b: ByteArray, off: Int, len: Int) {
            crc.update(b, off, len)
            size += len
        }
    }

    private fun contentTypes(out: Appendable, sheets: Int) {
        out.append(HEAD).append("<Types xmlns=\"$PACKAGE/content-types\">")
        out.append("<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>")
        out.append("<Default Extension=\"xml\" ContentType=\"application/xml\"/>")
        override(out, "/xl/workbook.xml", "$SPREADSHEET_TYPE.sheet.main+xml")
        for (i in 1..sheets) override(out, "/xl/worksheets/sheet$i.xml", "$SPREADSHEET_TYPE.worksheet+xml")
        override(out, "/docProps/core.xml", "application/vnd.openxmlformats-package.core-properties+xml")
        out.append("</Types>")
    }

    private fun override(out: Appendable, part: String, type: String) {
        out.append("<Override PartName=\"$part\" ContentType=\"$type\"/>")
    }

    private fun relationship(id: String, type: String, target: String): String = "<Relationship Id=\"$id\" Type=\"$type\" Target=\"$target\"/>"

    private fun rootRelationships(): String = HEAD + "<Relationships xmlns=\"$PACKAGE/relationships\">" +
        relationship("rId1", "$OFFICE_RELATIONSHIPS/officeDocument", "xl/workbook.xml") +
        relationship("rId2", "$PACKAGE/relationships/metadata/core-properties", "docProps/core.xml") +
        "</Relationships>"

    /** No dates: the same scan gives the same file. */
    private fun core(): String = HEAD + "<cp:coreProperties xmlns:cp=\"$PACKAGE/metadata/core-properties\" " +
        "xmlns:dc=\"http://purl.org/dc/elements/1.1/\"><dc:creator>CBOMatic</dc:creator></cp:coreProperties>"

    private fun workbook(out: Appendable, sheets: List<XlsxSheet>) {
        out.append(HEAD).append("<workbook xmlns=\"$MAIN\" xmlns:r=\"$OFFICE_RELATIONSHIPS\"><sheets>")
        sheets.forEachIndexed { i, s -> out.append("<sheet name=\"${s.name}\" sheetId=\"${i + 1}\" r:id=\"rId${i + 1}\"/>") }
        out.append("</sheets></workbook>")
    }

    private fun workbookRelationships(out: Appendable, sheets: Int) {
        out.append(HEAD).append("<Relationships xmlns=\"$PACKAGE/relationships\">")
        for (i in 1..sheets) out.append(relationship("rId$i", "$OFFICE_RELATIONSHIPS/worksheet", "worksheets/sheet$i.xml"))
        out.append("</Relationships>")
    }

    private fun worksheet(out: Appendable, rows: Sequence<List<String>>) {
        out.append(HEAD).append("<worksheet xmlns=\"$MAIN\">").append(COLUMNS).append("<sheetData>")
        var number = 0
        for (row in rows) {
            number++
            out.append("<row r=\"").append(number.toString()).append("\">")
            row.forEachIndexed { i, cell ->
                out.append("<c r=\"").append(column(i)).append(number.toString()).append("\" t=\"inlineStr\"><is><t xml:space=\"preserve\">")
                out.append(Sanitiser.xlsxCell(cell)).append("</t></is></c>")
            }
            out.append("</row>")
        }
        out.append("</sheetData></worksheet>")
    }

    /** `0` → `A`, `26` → `AA`. */
    private fun column(index: Int): String =
        if (index < LETTERS) ('A' + index).toString() else column(index / LETTERS - 1) + ('A' + index % LETTERS)
}
