package dev.cbomatic.tools.iana

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.security.MessageDigest
import java.util.Locale

/**
 * Generates `analyzers/src/main/resources/cbomatic/iana/tls-cipher-suites.csv` (DESIGN A.13) from a local copy of the
 * IANA "TLS Cipher Suites" registry CSV (`tls-parameters-4.csv`; columns Value, Description, DTLS-OK, Recommended,
 * Reference). Never downloads anything. Kept: rows with a single two-byte value (`0x13,0x01`) and a `TLS_…` name;
 * dropped: ranges, `Unassigned` and `Reserved` rows. Output: one comment line with the source SHA-256, a header, rows
 * sorted by code; UTF-8, `\n` line ends, final newline. The output depends only on the input bytes.
 */
public object IanaGenerator {
    public const val HEADER: String = "code,name,dtls_ok,recommended"
    private val VALUE = Regex("^0x([0-9A-Fa-f]{2}),0x([0-9A-Fa-f]{2})$")
    private val NAME = Regex("^TLS_[A-Z0-9_]+$")
    private val FLAG = Regex("^[A-Za-z]{0,3}$")

    /** One kept registry row; [code] is `0x1301`. */
    public data class Suite(val code: String, val name: String, val dtlsOk: String, val recommended: String)

    public fun suites(csv: String): List<Suite> {
        val rows = Csv.parse(csv)
        require(rows.isNotEmpty()) { "empty IANA CSV" }
        val head = rows.first().map { it.trim() }
        val iValue = head.indexOf("Value")
        val iName = head.indexOf("Description")
        val iDtls = head.indexOf("DTLS-OK")
        val iRec = head.indexOf("Recommended")
        require(iValue >= 0 && iName >= 0 && iDtls >= 0 && iRec >= 0) { "not the IANA TLS Cipher Suites CSV: header $head" }
        return rows.drop(1).mapNotNull { r ->
            if (r.size <= maxOf(iValue, iName, iDtls, iRec)) return@mapNotNull null
            val v = VALUE.matchEntire(r[iValue].trim()) ?: return@mapNotNull null
            val name = r[iName].trim().takeIf { NAME.matches(it) } ?: return@mapNotNull null
            val dtls = r[iDtls].trim().takeIf { FLAG.matches(it) } ?: return@mapNotNull null
            val rec = r[iRec].trim().takeIf { FLAG.matches(it) } ?: return@mapNotNull null
            Suite("0x" + (v.groupValues[1] + v.groupValues[2]).uppercase(Locale.ROOT), name, dtls, rec)
        }.sortedBy { it.code }.also { list ->
            val dup = list.groupBy { it.code }.filterValues { it.size > 1 }.keys
            require(dup.isEmpty()) { "duplicate codes $dup" }
        }
    }

    /** The generated file as text. */
    public fun generate(source: ByteArray): String = buildString {
        append("# source: IANA tls-parameters-4.csv sha256=").append(sha256(source)).append('\n')
        append(HEADER).append('\n')
        for (s in suites(source.toString(Charsets.UTF_8))) append("${s.code},${s.name},${s.dtlsOk},${s.recommended}\n")
    }

    public fun write(source: Path, output: Path) {
        output.parent?.let { Files.createDirectories(it) }
        Files.write(output, generate(Files.readAllBytes(source)).toByteArray(Charsets.UTF_8))
    }

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it.toInt() and 0xff) }
}

/** RFC 4180 CSV: quoted fields with `""` escapes and embedded commas or line breaks; CRLF or LF rows. */
internal object Csv {
    fun parse(text: String): List<List<String>> {
        val rows = mutableListOf<List<String>>()
        var row = mutableListOf<String>()
        val field = StringBuilder()
        var quoted = false
        var i = 0
        val s = text.removePrefix("\uFEFF")
        while (i < s.length) {
            val c = s[i]
            when {
                quoted && c == '"' && i + 1 < s.length && s[i + 1] == '"' -> {
                    field.append('"')
                    i++
                }
                c == '"' -> quoted = !quoted
                !quoted && c == ',' -> {
                    row += field.toString()
                    field.clear()
                }
                !quoted && (c == '\n' || c == '\r') -> {
                    if (c == '\r' && i + 1 < s.length && s[i + 1] == '\n') i++
                    row += field.toString()
                    field.clear()
                    if (row.any { it.isNotEmpty() }) rows += row
                    row = mutableListOf()
                }
                else -> field.append(c)
            }
            i++
        }
        row += field.toString()
        if (row.any { it.isNotEmpty() }) rows += row
        return rows
    }
}

/** `generateIana <ianaCsv> <output>`. */
public fun main(args: Array<String>) {
    require(args.size == 2) { "usage: generateIana <ianaCsv> <output>" }
    IanaGenerator.write(Paths.get(args[0]), Paths.get(args[1]))
}
