package dev.cbomatic.outputs.csv

import dev.cbomatic.outputs.Utf8Out
import java.io.OutputStream

/**
 * RFC 4180 writer for every CBOMatic CSV (DESIGN §8.6, AD1): UTF-8 with BOM, CRLF after every record including the
 * last, fields quoted when they hold `,`, `"`, CR or LF, inner quotes doubled. A line break inside a quoted field is
 * written as CR LF. An empty row is an empty record (just CR LF); a one-cell row has no trailing comma.
 *
 * Cells must already be sanitised ([dev.cbomatic.outputs.sanitise.Sanitiser.csvCell]); this class only encodes.
 */
public object CsvWriter {
    private val BOM = byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte())
    private const val CRLF = "\r\n"

    /** Encodes [rows] as one CSV file. */
    public fun encode(rows: List<List<String>>): ByteArray = Utf8Out.bytes { write(rows.asSequence(), it) }

    /** Writes [rows] as one CSV file to [out], row by row. */
    public fun write(rows: Sequence<List<String>>, out: OutputStream) {
        out.write(BOM)
        Utf8Out.write(out) { text ->
            for (row in rows) {
                row.forEachIndexed { i, cell ->
                    if (i > 0) text.append(',')
                    text.append(field(cell))
                }
                text.append(CRLF)
            }
        }
    }

    /** One field: quoted when needed; any CR, LF or CR LF inside becomes CR LF. */
    internal fun field(cell: String): String {
        val needsQuotes = cell.any { it == ',' || it == '"' || it == '\r' || it == '\n' }
        if (!needsQuotes) return cell
        val normalised = cell.replace("\r\n", "\n").replace('\r', '\n').replace("\n", CRLF)
        return "\"" + normalised.replace("\"", "\"\"") + "\""
    }
}
