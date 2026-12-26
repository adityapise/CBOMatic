package dev.cbomatic.analyzers.material

/**
 * JS source text prepared for the material, pin and marker scans (§5.5 JS row): adjacent string literals joined by `+`
 * become one literal, then the escapes `\n`, `\r`, `\t`, `\uXXXX`, `\u{X…}`, `\xXX`, `\/`, `\\`, `\"`, `\'` and `` \` ``
 * are decoded in one left-to-right pass. The whole text is transformed, not a token stream: minified bundles hold regex
 * literals and comments a small tokenizer would misread, and the detectors find their values inside the text anyway.
 */
public object JsText {
    /** `"…" + "…"`, `'…' +\n '…'`: the closing quote, the `+` and the opening quote go. */
    private val JOIN = Regex("([\"'`])\\s*\\+\\s*([\"'`])")
    private const val HEX = 16
    private const val U4 = 4
    private const val X2 = 2
    private const val MAX_CODE_POINT = 0x10FFFF
    private const val MAX_CODE_POINT_DIGITS = 6

    /** [src] with literal joins removed and escapes decoded. */
    public fun prepare(src: String): String = unescape(join(src))

    /** Removes `" + "` between adjacent literals (any quote kind on either side). */
    public fun join(src: String): String = JOIN.replace(src, "")

    /** Decodes JS string escapes; an unknown or broken escape keeps the character after the backslash. */
    public fun unescape(s: String): String {
        if ('\\' !in s) return s
        val out = StringBuilder(s.length)
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (c != '\\' || i + 1 >= s.length) {
                out.append(c)
                i++
                continue
            }
            val n = s[i + 1]
            i += 2
            when (n) {
                'n' -> out.append('\n')
                'r' -> out.append('\r')
                't' -> out.append('\t')
                'b' -> out.append('\b')
                'f' -> out.append('\u000C')
                'v' -> out.append('\u000B')
                '0' -> out.append('\u0000')
                'u' -> i = unicode(s, i, out)
                'x' -> {
                    val v = hex(s, i, X2)
                    if (v != null) {
                        out.append(v.toChar())
                        i += X2
                    } else {
                        out.append('x')
                    }
                }
                '\r', '\n' -> Unit // line continuation
                else -> out.append(n)
            }
        }
        return out.toString()
    }

    /** `\uXXXX` or `\u{X…}` starting after the `u` at [at]; returns the index after the escape. */
    private fun unicode(s: String, at: Int, out: StringBuilder): Int {
        if (at < s.length && s[at] == '{') {
            // Only the next few characters are searched, so a text full of `\u{` stays linear.
            val close = (at + 1..minOf(at + 1 + MAX_CODE_POINT_DIGITS, s.length - 1)).firstOrNull { s[it] == '}' } ?: at
            val cp = if (close > at + 1) hex(s, at + 1, close - at - 1) else null
            if (cp != null && cp <= MAX_CODE_POINT) {
                out.appendCodePoint(cp)
                return close + 1
            }
        } else {
            val v = hex(s, at, U4)
            if (v != null) {
                out.append(v.toChar())
                return at + U4
            }
        }
        out.append('u')
        return at
    }

    private fun hex(s: String, at: Int, n: Int): Int? {
        if (at + n > s.length) return null
        var v = 0
        for (k in 0 until n) {
            val d = Character.digit(s[at + k], HEX)
            if (d < 0) return null
            v = v * HEX + d
        }
        return v
    }
}
