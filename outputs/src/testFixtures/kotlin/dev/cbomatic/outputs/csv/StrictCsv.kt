package dev.cbomatic.outputs.csv

import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * A strict RFC 4180 reader for the CSV outputs: UTF-8 with BOM, CR LF after every record. It fails on a quote inside an
 * unquoted cell, on text behind a closing quote and on a CR or LF outside quotes, so input text that got through
 * unquoted cannot pass as cells. An empty line is an empty record.
 */
object StrictCsv {
    private val BOM = byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte())

    fun text(bytes: ByteArray): String {
        assertTrue(bytes.size >= BOM.size && bytes.copyOfRange(0, BOM.size).contentEquals(BOM), "file must start with EF BB BF")
        return bytes.copyOfRange(BOM.size, bytes.size).toString(Charsets.UTF_8)
    }

    fun parse(bytes: ByteArray): List<List<String>> {
        val s = text(bytes)
        val rows = mutableListOf<List<String>>()
        var row = mutableListOf<String>()
        var i = 0
        while (i < s.length) {
            if (row.isEmpty() && s.startsWith("\r\n", i)) {
                rows += emptyList<String>()
                i += 2
                continue
            }
            val cell = StringBuilder()
            i = if (s[i] == '"') quoted(s, i + 1, cell) else plain(s, i, cell)
            row += cell.toString()
            when {
                s.startsWith("\r\n", i) -> {
                    rows += row
                    row = mutableListOf()
                    i += 2
                }
                i < s.length && s[i] == ',' -> {
                    i++
                    if (i == s.length) fail("file must end with CR LF after the last record")
                    if (s.startsWith("\r\n", i)) {
                        rows += row + ""
                        row = mutableListOf()
                        i += 2
                    }
                }
                else -> fail("record ${rows.size + 1}: unexpected text or file end after cell ${row.size}")
            }
        }
        return rows
    }

    /** Reads up to the closing quote; returns the index behind it. */
    private fun quoted(s: String, from: Int, cell: StringBuilder): Int {
        var i = from
        while (i < s.length) {
            if (s[i] != '"') {
                cell.append(s[i++])
            } else if (i + 1 < s.length && s[i + 1] == '"') {
                cell.append('"')
                i += 2
            } else {
                return i + 1
            }
        }
        fail("unclosed quote")
    }

    /** Reads up to the next comma or CR LF; returns its index. */
    private fun plain(s: String, from: Int, cell: StringBuilder): Int {
        var i = from
        while (i < s.length && s[i] != ',' && !s.startsWith("\r\n", i)) {
            if (s[i] == '"' || s[i] == '\r' || s[i] == '\n') fail("quote or line break in an unquoted cell: $cell")
            cell.append(s[i++])
        }
        return i
    }
}
