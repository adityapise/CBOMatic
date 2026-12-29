package dev.cbomatic.outputs.sanitise

import java.util.Locale

/**
 * The one sanitiser for every input-derived string that reaches an output (DESIGN §11.2).
 *
 * | Target | Rule |
 * |---|---|
 * | Terminal, logs | control characters, ANSI escapes and bidi overrides escaped as `\uXXXX` |
 * | CSV | cells starting with `= + - @ TAB CR LF` get a leading `'`; other control characters, ANSI escapes and bidi overrides escaped as for the terminal; RFC 4180 quoting is done by the CSV writer |
 * | HTML | context-aware escaping (text and quoted attribute values; `=` and `(` as character references too); controls and bidi overrides made visible |
 * | Markdown | input text only inside inline code spans (fence longer than any backtick run) or fenced blocks; domains and URLs in prose are defanged |
 * | XLSX | XML escaping; characters XML 1.0 cannot hold, controls and bidi overrides as `\uXXXX`; cut at Excel's [XLSX_MAX_CHARS] with [XLSX_CUT] |
 * | All | length cap of [MAX_CHARS] code points, then `…` |
 *
 * The cap applies to each input-derived value ([cap]); the per-target functions apply it themselves. Cells or blocks
 * built by CBOMatic from several capped values (disclaimer, List, Appendix-T summaries) are not cut again.
 */
public object Sanitiser {
    /** §11.2 length cap, in code points. */
    public const val MAX_CHARS: Int = 512

    /** Appended after a cut value. */
    public const val ELLIPSIS: String = "…"

    /** Excel's limit of one cell, in UTF-16 units. */
    public const val XLSX_MAX_CHARS: Int = 32_767

    /** Ends a cell that was cut at [XLSX_MAX_CHARS]. */
    public const val XLSX_CUT: String = " … [cut at Excel's cell limit]"

    /** Excel reads `_x0041_` in cell text as `A`; the underscore in front of such text is written as `_x005F_`. */
    private val xlsxEscape = Regex("_(?=x[0-9A-Fa-f]{4}_)")

    /** LF too: the CSV writer turns it into CR LF, so the written cell would start with CR (T09). */
    private val CSV_FORMULA_START = setOf('=', '+', '-', '@', '\t', '\r', '\n')
    private const val BACKTICK = '`'
    private const val MIN_FENCE = 3
    private val domain = Regex("(?i)\\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}\\b")
    private val scheme = Regex("(?i)\\bhttp(s?)://")

    /** Cuts [value] after [MAX_CHARS] code points and appends `…`; never splits a surrogate pair. */
    public fun cap(value: String): String {
        if (value.codePointCount(0, value.length) <= MAX_CHARS) return value
        return value.substring(0, value.offsetByCodePoints(0, MAX_CHARS)) + ELLIPSIS
    }

    /**
     * JSON string target (CycloneDX, P18): capped; controls other than CR, LF and TAB, bidi overrides and U+2028/U+2029
     * shown as `\uXXXX` text so no viewer reorders or splits the value. Quotes, backslashes and the kept CR/LF/TAB are
     * escaped by the JSON encoder.
     */
    public fun json(value: String): String = escapeInvisible(cap(value), keepLineBreaks = true, keepTab = true)

    /** Terminal and log target: capped; C0/C1 controls (incl. ESC, CR, LF, TAB), DEL and bidi/line-separator characters escaped. */
    public fun terminal(value: String): String = escapeInvisible(cap(value), keepLineBreaks = false, keepTab = false)

    /**
     * Terminal/text target for CBOMatic's own texts that embed input parts already capped (the §7.6 disclaimer):
     * escaped as [terminal], not cut again (§11.2 "All" row).
     */
    public fun terminalText(text: String): String = escapeInvisible(text, keepLineBreaks = false, keepTab = false)

    /**
     * CSV cell rule (A.7: applied to the finished cell, after footnote text is added). A cell that starts with
     * `=`, `+`, `-`, `@`, TAB, CR or LF gets a leading `'`. ANSI escapes, control characters and bidi overrides are
     * escaped as [terminal]; TAB, CR and LF stay, since the rule above and the writer's quoting handle them. Quoting is
     * the writer's job. Not capped: cap input-derived parts with [csvValue] or [cap] before they are joined into a cell.
     */
    public fun csvCell(cell: String): String {
        val visible = escapeInvisible(cell, keepLineBreaks = true, keepTab = true)
        return if (cell.isNotEmpty() && cell[0] in CSV_FORMULA_START) "'$visible" else visible
    }

    /** An input-derived value that is a whole CSV cell: capped, then [csvCell]. */
    public fun csvValue(value: String): String = csvCell(cap(value))

    /**
     * XLSX text cell (`inlineStr`, so nothing is ever a formula): the value as the content of its `<t>` element. Line
     * breaks become LF; other controls, bidi overrides and characters that XML 1.0 cannot hold (lone surrogates,
     * U+FFFE, U+FFFF) are shown as `\uXXXX`; a cell above Excel's limit is cut with [XLSX_CUT]; then XML escaping.
     */
    public fun xlsxCell(cell: String): String {
        val lines = cell.replace("\r\n", "\n").replace('\r', '\n')
        var v = escapeNotXml(escapeInvisible(lines, keepLineBreaks = true, keepTab = true))
        if (v.length > XLSX_MAX_CHARS) {
            var end = XLSX_MAX_CHARS - XLSX_CUT.length
            if (v[end - 1].isHighSurrogate()) end--
            v = v.substring(0, end) + XLSX_CUT
        }
        return xlsxEscape.replace(v, "_x005F_").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    }

    private fun escapeNotXml(v: String): String {
        if (v.none { it.isSurrogate() || it >= '\uFFFE' }) return v
        val sb = StringBuilder(v.length + 16)
        var i = 0
        while (i < v.length) {
            val c = v[i]
            if (c.isHighSurrogate() && i + 1 < v.length && v[i + 1].isLowSurrogate()) {
                sb.append(c).append(v[i + 1])
                i += 2
                continue
            }
            if (c.isSurrogate() || c >= '\uFFFE') sb.append("\\u").append(String.format(Locale.ROOT, "%04X", c.code)) else sb.append(c)
            i++
        }
        return sb.toString()
    }

    /**
     * HTML text content: capped; `& < > " '` escaped, and `=` and `(` written as character references so no
     * `src=`, `href=` or `url(` text from input appears in the file bytes (P19b); controls and bidi overrides shown
     * as `\uXXXX`.
     */
    public fun htmlText(value: String): String = htmlComposed(cap(value))

    /**
     * HTML text built by CBOMatic from input parts already capped (CSV cells, Appendix-T summaries, the disclaimer):
     * escaped as [htmlText], not cut again (§11.2 "All" row). Line breaks become `\n`: the pages have LF line ends (A.10).
     */
    public fun htmlComposed(text: String): String =
        escapeHtml(escapeInvisible(text.replace("\r\n", "\n").replace('\r', '\n'), keepLineBreaks = true, keepTab = true))

    /** HTML prose for rule-pack texts: capped, domains and URLs [defang]ed, then escaped as [htmlText]. */
    public fun htmlProse(value: String): String = htmlComposed(defang(cap(value)))

    /** HTML attribute value (always written inside double quotes): as [htmlText], with line breaks and TAB escaped too. */
    public fun htmlAttribute(value: String): String = escapeHtml(escapeInvisible(cap(value), keepLineBreaks = false, keepTab = false))

    /**
     * Markdown inline code span: capped; controls escaped; line breaks become spaces; the fence is one backtick longer
     * than the longest backtick run in the value; padded with spaces when the value starts or ends with a backtick or
     * a space. With [inTable], every `|` ends up behind an odd number of backslashes (`\|`), so a GFM table row cannot
     * be split even when the value itself has a backslash before the pipe.
     */
    public fun markdownCode(value: String, inTable: Boolean = false): String {
        val v0 = escapeInvisible(cap(value).replace("\r\n", " ").replace('\r', ' ').replace('\n', ' '), keepLineBreaks = false, keepTab = true)
        val v = if (inTable) escapeTablePipes(v0) else v0
        if (v.isEmpty()) return "` `"
        val fence = BACKTICK.toString().repeat(longestBacktickRun(v) + 1)
        val pad = v.first() == BACKTICK || v.last() == BACKTICK || v.first() == ' ' || v.last() == ' '
        return if (pad) "$fence $v $fence" else "$fence$v$fence"
    }

    /**
     * Markdown fenced block: capped; line breaks normalised to `\n`; other controls escaped; the fence is at least
     * three backticks and longer than any backtick run in the value. Ends with `\n` after the closing fence.
     */
    public fun markdownBlock(value: String): String {
        val v = escapeInvisible(cap(value).replace("\r\n", "\n").replace('\r', '\n'), keepLineBreaks = true, keepTab = true)
        val fence = BACKTICK.toString().repeat(maxOf(MIN_FENCE, longestBacktickRun(v) + 1))
        val body = if (v.endsWith("\n")) v else "$v\n"
        return "$fence\n$body$fence\n"
    }

    /**
     * Markdown prose for rule-pack texts (message, what to do, sources), which a custom `--policy` pack can supply:
     * capped; line breaks become spaces; controls escaped; the Markdown characters that can start a link, image, HTML
     * tag, code span, emphasis, table cell or heading are backslash-escaped; then domains and URLs are [defang]ed.
     */
    public fun markdownProse(value: String): String {
        val flat = escapeInvisible(cap(value).replace("\r\n", " ").replace('\r', ' ').replace('\n', ' '), keepLineBreaks = false, keepTab = false)
        val sb = StringBuilder(flat.length + 8)
        for (c in flat) {
            if (c in MARKDOWN_SPECIAL) sb.append('\\')
            sb.append(c)
        }
        return defang(sb.toString())
    }

    private const val MARKDOWN_SPECIAL = "\\`*_[]<>!|~#"

    /** Defangs domains and URLs in text outside code spans: `https://x.example` → `hxxps://x[.]example`. */
    public fun defang(text: String): String =
        domain.replace(scheme.replace(text) { m -> "hxxp${m.groupValues[1]}://" }) { m -> m.value.replace(".", "[.]") }

    /** Adds one backslash before each `|` that follows an even number of backslashes (0, 2, …). */
    private fun escapeTablePipes(v: String): String {
        val sb = StringBuilder(v.length + 8)
        var slashes = 0
        for (c in v) {
            if (c == '|' && slashes % 2 == 0) sb.append('\\')
            sb.append(c)
            slashes = if (c == '\\') slashes + 1 else 0
        }
        return sb.toString()
    }

    private fun longestBacktickRun(v: String): Int {
        var best = 0
        var run = 0
        for (c in v) {
            run = if (c == BACKTICK) run + 1 else 0
            if (run > best) best = run
        }
        return best
    }

    private fun escapeHtml(v: String): String {
        val sb = StringBuilder(v.length + v.length / 8)
        for (c in v) {
            when (c) {
                '&' -> sb.append("&amp;")
                '<' -> sb.append("&lt;")
                '>' -> sb.append("&gt;")
                '"' -> sb.append("&quot;")
                '\'' -> sb.append("&#39;")
                '=' -> sb.append("&#61;")
                '(' -> sb.append("&#40;")
                else -> sb.append(c)
            }
        }
        return sb.toString()
    }

    /** Escapes C0/C1 controls, DEL, bidi controls and U+2028/U+2029 as `\uXXXX` (upper-case hex). */
    private fun escapeInvisible(v: String, keepLineBreaks: Boolean, keepTab: Boolean): String {
        if (v.none { isInvisible(it) }) return v
        val sb = StringBuilder(v.length + 16)
        for (c in v) {
            val keep = (keepLineBreaks && (c == '\n' || c == '\r')) || (keepTab && c == '\t')
            if (!keep && isInvisible(c)) sb.append("\\u").append(String.format(Locale.ROOT, "%04X", c.code)) else sb.append(c)
        }
        return sb.toString()
    }

    private fun isInvisible(c: Char): Boolean =
        c.code < 0x20 || c.code in 0x7F..0x9F || c == '\u061C' || c == '\u200B' || c == '\u200E' || c == '\u200F' ||
            c in '\u202A'..'\u202E' || c in '\u2066'..'\u2069' || c == '\u2028' || c == '\u2029'
}
