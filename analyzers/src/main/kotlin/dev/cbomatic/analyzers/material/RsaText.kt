package dev.cbomatic.analyzers.material

/**
 * One RSA key written as text, its two public numbers still encoded. [modulus] and [exponent] are null when the text is
 * longer than any allowed value. Private numbers are never copied out: [privateBytes] is only the length the longest
 * one encodes, 0 when there is none in the right alphabet.
 */
internal class RsaText(val label: String, val offset: Int, val modulus: String?, val exponent: String?, val privateBytes: Int)

/** [tooDeep]: a text that names RSA is nested below the depth cap, so it was not read. */
internal class RsaRead(val keys: List<RsaText>, val tooDeep: Boolean)

/**
 * RSA keys written as JWK (`"kty":"RSA"`) or XML (`<RSAKeyValue>`), F02c. Both readers take only a whole well-formed
 * document, so a key in a comment or inside normal text is not one. They are single passes without recursion, with a
 * depth cap, and resolve nothing: a DOCTYPE or an entity declaration ends the XML reader with no key.
 */
internal object RsaTextReader {
    private const val MAX_DEPTH = 64

    /** `=` as some JSON writers, Gson by default, put it into a string. */
    private const val ESCAPED_PAD = "\\u003d"

    /** At most [maxKeys] keys; none when [text] is not a JSON or XML document. */
    fun read(text: String, maxValueChars: Int, maxKeys: Int): RsaRead {
        var i = 0
        if (text.startsWith("\uFEFF")) i = 1 else if (text.startsWith("\u00EF\u00BB\u00BF")) i = 3
        while (i < text.length && isSpace(text[i])) i++
        var tooDeep = false
        val keys = when (text.getOrNull(i)) {
            '{', '[' -> Jwk(text, i, maxValueChars, maxKeys).let { r -> r.read().also { tooDeep = r.tooDeep } }
            '<' -> Xml(text, i, maxValueChars, maxKeys).let { r -> r.read().also { tooDeep = r.tooDeep } }
            else -> null
        }
        return RsaRead(keys.orEmpty(), tooDeep && (text.contains("\"RSA\"") || text.contains("RSAKeyValue")))
    }

    /**
     * How many bytes the base64 or base64url text in [r] encodes, counted in place; 0 when anything else is in it, so
     * that a placeholder such as `***` is no private value, and 0 for one repeated character such as `xxxx` (F02k).
     * Both alphabets count in both formats, as a key is private
     * however its writer encoded it. [xml] text may be wrapped; a JSON string may write `/` as `\/` and `=` as `\u003d`.
     */
    private fun encodedBytes(s: String, r: IntRange, xml: Boolean): Int {
        var chars = 0
        var padding = 0
        var first = ' '
        var varied = false
        var i = r.first
        while (i <= r.last) {
            val c = s[i]
            when {
                xml && isSpace(c) -> Unit
                !xml && c == '\\' && i < r.last && s[i + 1] == '/' -> Unit
                !xml && i + ESCAPED_PAD.length - 1 <= r.last && s.startsWith(ESCAPED_PAD, i, ignoreCase = true) -> {
                    if (++padding > 2) return 0
                    i += ESCAPED_PAD.length - 1
                }
                c == '=' -> if (++padding > 2) return 0
                padding == 0 && (c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9' || c in "+/-_") -> {
                    if (chars++ == 0) first = c else if (c != first) varied = true
                }
                else -> return 0
            }
            i++
        }
        return if (varied) (chars.toLong() * 3 / 4).toInt() else 0
    }

    private fun isSpace(c: Char) = c == ' ' || c == '\t' || c == '\r' || c == '\n'

    /** One open JSON object or array. A string value is kept as its place in the text. */
    private class Frame(val obj: Boolean, val start: Int) {
        var name: String? = null
        var rsa = false
        var privateBytes = 0
        var n: IntRange? = null
        var e: IntRange? = null
    }

    private class Jwk(private val s: String, private var p: Int, private val maxChars: Int, private val maxKeys: Int) {
        private val stack = ArrayList<Frame>()
        private val out = ArrayList<RsaText>()
        private var escaped = false
        var tooDeep = false

        /** Null when the text is not one JSON value from start to end. */
        fun read(): List<RsaText>? {
            while (true) {
                if (!value()) return null
                // After a value: the next member, or the end of one or more containers.
                while (true) {
                    ws()
                    val top = stack.lastOrNull() ?: return out.takeIf { p == s.length }
                    val c = s.getOrNull(p++) ?: return null
                    if (c == ',') {
                        if (top.obj && !name()) return null
                        break
                    }
                    if (c != if (top.obj) '}' else ']') return null
                    close()
                }
            }
        }

        /** Reads up to the end of one scalar or empty container; opens containers on the way. */
        private fun value(): Boolean {
            while (true) {
                ws()
                when (val c = s.getOrNull(p)) {
                    '{', '[' -> {
                        if (stack.size >= MAX_DEPTH) {
                            tooDeep = true
                            return false
                        }
                        val f = Frame(c == '{', p++)
                        stack.add(f)
                        ws()
                        if (s.getOrNull(p) == if (f.obj) '}' else ']') {
                            p++
                            close()
                            return true
                        }
                        if (f.obj && !name()) return false
                    }
                    '"' -> {
                        val v = string() ?: return false
                        stack.lastOrNull()?.let { member(it, v) }
                        return true
                    }
                    else -> return literal()
                }
            }
        }

        private fun name(): Boolean {
            ws()
            if (s.getOrNull(p) != '"') return false
            val r = string() ?: return false
            stack.last().name = NAMES.firstOrNull { isName(r, it) }
            ws()
            return s.getOrNull(p++) == ':'
        }

        /** Whether the member name in [r] is [name], also when written with `\uXXXX` escapes. */
        private fun isName(r: IntRange, name: String): Boolean {
            var i = r.first
            for (expected in name) {
                if (i > r.last) return false
                var c = s[i++]
                if (c == '\\') {
                    if (s[i] != 'u' || i + HEX_DIGITS > r.last) return false
                    c = s.substring(i + 1, i + 1 + HEX_DIGITS).toIntOrNull(HEX)?.toChar() ?: return false
                    i += 1 + HEX_DIGITS
                }
                if (c != expected) return false
            }
            return i == r.last + 1
        }

        private fun member(f: Frame, v: IntRange) {
            if (!f.obj) return
            val plain = v.takeUnless { escaped }
            when (f.name) {
                "kty" -> f.rsa = plain != null && v.last + 1 - v.first == RSA.length && s.startsWith(RSA, v.first)
                "n" -> f.n = plain ?: unpadded(v)
                "e" -> f.e = plain ?: unpadded(v)
                null -> Unit
                else -> f.privateBytes = maxOf(f.privateBytes, encodedBytes(s, v, xml = false))
            }
        }

        /** [v] without up to two escaped padding characters at its end; null when another escape is in it. */
        private fun unpadded(v: IntRange): IntRange? {
            var end = v.last + 1
            repeat(2) { if (end - ESCAPED_PAD.length >= v.first && s.startsWith(ESCAPED_PAD, end - ESCAPED_PAD.length, ignoreCase = true)) end -= ESCAPED_PAD.length }
            return (v.first until end).takeIf { r -> r.none { s[it] == '\\' } }
        }

        private fun close() {
            val f = stack.removeAt(stack.lastIndex)
            val n = f.n
            val e = f.e
            if (f.rsa && n != null && e != null && out.size < maxKeys) {
                out.add(RsaText("JWK", f.start, text(n), text(e), f.privateBytes))
            }
        }

        private fun text(r: IntRange): String? = if (r.last + 1 - r.first > maxChars) null else s.substring(r.first, r.last + 1)

        /** The content of the string at [p]; [escaped] tells whether it holds a backslash. */
        private fun string(): IntRange? {
            escaped = false
            val from = ++p
            while (p < s.length) {
                val c = s[p]
                if (c == '"') return from until p++
                if (c < ' ') return null
                if (c == '\\') {
                    escaped = true
                    p++
                }
                p++
            }
            return null
        }

        private fun literal(): Boolean {
            for (word in WORDS) {
                if (s.startsWith(word, p)) {
                    p += word.length
                    return true
                }
            }
            val from = p
            var digit = false
            while (p < s.length && s[p] in NUMBER) digit = s[p++] in '0'..'9' || digit
            return p > from && digit
        }

        private fun ws() {
            while (p < s.length && isSpace(s[p])) p++
        }

        private companion object {
            const val RSA = "RSA"
            const val HEX = 16
            const val HEX_DIGITS = 4
            const val NUMBER = "0123456789+-.eE"
            val WORDS = listOf("true", "false", "null")

            /** `kty`, the public numbers, and the private ones of RFC 7518 that give the key away. */
            val NAMES = listOf("kty", "n", "e", "d", "p", "q", "dp", "dq")
        }
    }

    /** One open `<RSAKeyValue>`: its direct children by local name. */
    private class Value(val start: Int, val depth: Int) {
        var field: String? = null
        var from = 0
        val fields = HashMap<String, IntRange>()

        /** The one CDATA section of the open field, markers included. */
        var cdata: IntRange? = null
        var privateBytes = 0
        var bad = false
    }

    private class Xml(private val s: String, private var p: Int, private val maxChars: Int, private val maxKeys: Int) {
        private val open = ArrayList<String>()
        private val out = ArrayList<RsaText>()
        private var rsa: Value? = null
        private var roots = 0
        var tooDeep = false

        /** Null when the text is not one well-formed document without a DOCTYPE. */
        fun read(): List<RsaText>? {
            while (p < s.length) {
                if (s[p] != '<') {
                    if (open.isEmpty() && !isSpace(s[p])) return null
                    p++
                } else if (!markup()) {
                    return null
                }
            }
            return out.takeIf { roots == 1 && open.isEmpty() }
        }

        private fun markup(): Boolean = when {
            s.startsWith("<!--", p) -> skip("<!--", "-->")
            s.startsWith(CDATA, p) -> open.isNotEmpty() && skip(CDATA, CDATA_END)
            s.startsWith("<?", p) -> skip("<?", "?>")
            s.startsWith("<!", p) -> false
            s.startsWith("</", p) -> end()
            else -> start()
        }

        /** A comment, CDATA section or processing instruction. Inside a number it makes the key unreadable. */
        private fun skip(from: String, to: String): Boolean {
            val i = s.indexOf(to, p + from.length)
            if (i < 0) return false
            rsa?.let { v ->
                if (v.field != null) {
                    if (from == CDATA && open.size == v.depth + 1 && v.cdata == null) v.cdata = p until i + to.length else v.bad = true
                }
            }
            p = i + to.length
            return true
        }

        private fun name(): String? {
            val from = p
            while (p < s.length && !isSpace(s[p]) && s[p] !in "<>/=\"'") p++
            return if (p == from) null else s.substring(from, p)
        }

        private fun ws() {
            while (p < s.length && isSpace(s[p])) p++
        }

        private fun start(): Boolean {
            val at = p++
            val name = name() ?: return false
            var empty = false
            while (true) {
                ws()
                val c = s.getOrNull(p) ?: return false
                if (c == '>') break
                if (s.startsWith("/>", p)) {
                    empty = true
                    p++
                    break
                }
                if (!attribute()) return false
            }
            p++
            if (open.isEmpty() && ++roots > 1) return false
            if (open.size >= MAX_DEPTH) {
                tooDeep = true
                return false
            }
            open.add(name)
            opened(name.substringAfter(':'), at)
            if (empty) closed()
            return true
        }

        private fun attribute(): Boolean {
            if (name() == null) return false
            ws()
            if (s.getOrNull(p++) != '=') return false
            ws()
            val quote = s.getOrNull(p++) ?: return false
            if (quote != '"' && quote != '\'') return false
            while (p < s.length && s[p] != quote) if (s[p++] == '<') return false
            return p++ < s.length
        }

        private fun end(): Boolean {
            val at = p
            p += 2
            val name = name() ?: return false
            ws()
            if (s.getOrNull(p++) != '>' || open.lastOrNull() != name) return false
            rsa?.let { v ->
                val field = v.field
                if (field != null && open.size == v.depth + 1) {
                    val r = content(v, at)
                    v.fields[field] = r
                    if (field in PRIVATE) v.privateBytes = maxOf(v.privateBytes, encodedBytes(s, r, xml = true))
                }
            }
            closed()
            return true
        }

        /** The field's text: all of it, or the inside of its CDATA section when only white space is around that. */
        private fun content(v: Value, end: Int): IntRange {
            val c = v.cdata ?: return v.from until end
            if ((v.from until c.first).any { !isSpace(s[it]) } || (c.last + 1 until end).any { !isSpace(s[it]) }) v.bad = true
            return c.first + CDATA.length until c.last + 1 - CDATA_END.length
        }

        private fun opened(local: String, at: Int) {
            val v = rsa
            if (v == null) {
                if (local == ROOT) rsa = Value(at, open.size)
            } else if (v.field != null) {
                v.bad = true
            } else if (open.size == v.depth + 1 && local in FIELDS) {
                v.field = local
                v.from = p
                v.cdata = null
            }
        }

        private fun closed() {
            val depth = open.size
            open.removeAt(open.lastIndex)
            val v = rsa ?: return
            if (depth == v.depth + 1) v.field = null
            if (depth != v.depth) return
            rsa = null
            val n = v.fields[MODULUS]
            val e = v.fields[EXPONENT]
            if (!v.bad && n != null && e != null && out.size < maxKeys) out.add(RsaText("XML RSAKeyValue", v.start, text(n), text(e), v.privateBytes))
        }

        /** The text without the white space XML-DSig wraps base64 with. */
        private fun text(r: IntRange): String? =
            if (r.last + 1 - r.first > maxChars) null else s.substring(r.first, r.last + 1).filterNot { isSpace(it) }

        private companion object {
            const val ROOT = "RSAKeyValue"
            const val MODULUS = "Modulus"
            const val EXPONENT = "Exponent"
            const val CDATA = "<![CDATA["
            const val CDATA_END = "]]>"
            val PRIVATE = setOf("D", "P", "Q", "DP", "DQ")
            val FIELDS = setOf(MODULUS, EXPONENT, "D", "P", "Q", "DP", "DQ", "InverseQ")
        }
    }
}
