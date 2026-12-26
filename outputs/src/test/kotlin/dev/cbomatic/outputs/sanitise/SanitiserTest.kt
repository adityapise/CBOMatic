package dev.cbomatic.outputs.sanitise

import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test

class SanitiserTest {
    @Test
    fun `cap keeps 512 code points then an ellipsis`() {
        assertEquals("a".repeat(512), Sanitiser.cap("a".repeat(512)))
        assertEquals("a".repeat(512) + "…", Sanitiser.cap("a".repeat(800)))
    }

    @Test
    fun `cap never splits a surrogate pair`() {
        val emoji = "\uD83D\uDE00"
        val capped = Sanitiser.cap(emoji.repeat(600))
        assertEquals(emoji.repeat(512) + "…", capped)
    }

    @Test
    fun `csv cells with a formula start get a leading quote`() {
        for (hostile in listOf("=1+1", "+cmd", "-2", "@x", "\tx", "\rx", "\nx")) {
            assertEquals("'$hostile", Sanitiser.csvCell(hostile), "for ${hostile.first().code}")
        }
        for (plain in listOf("AES-256-GCM", "", "1.2; 1.3", "# F1: n/a", " =not first", "x=1")) {
            assertEquals(plain, Sanitiser.csvCell(plain))
        }
    }

    @Test
    fun `csv cells show ANSI escapes, control characters and bidi overrides as text, line breaks and TAB stay`() {
        assertEquals("a\\u001B[31mred\\u0000b\\u202Ec\\u2066d\\u0085e\\u007Ff\\u2028g", Sanitiser.csvCell("a\u001B[31mred\u0000b\u202Ec\u2066d\u0085e\u007Ff\u2028g"))
        assertEquals("x\r\ny\tz", Sanitiser.csvCell("x\r\ny\tz"))
        assertEquals("'=1\\u202E", Sanitiser.csvCell("=1\u202E"))
        assertEquals("\\u001B=1", Sanitiser.csvCell("\u001B=1"))
    }

    @Test
    fun `csvValue caps before the formula rule`() {
        val v = Sanitiser.csvValue("=" + "b".repeat(700))
        assertTrue(v.startsWith("'="))
        assertTrue(v.endsWith("…"))
        assertEquals(1 + 512 + 1, v.length)
    }

    @Test
    fun `terminal escapes controls ANSI and bidi overrides`() {
        val out = Sanitiser.terminal("a\u001B[31mred\r\nb\u202Ec\u2066d\u0085e\u007F\tf")
        assertEquals("a\\u001B[31mred\\u000D\\u000Ab\\u202Ec\\u2066d\\u0085e\\u007F\\u0009f", out)
        assertFalse(out.any { it.code < 0x20 })
    }

    @Test
    fun `terminal is capped`() {
        assertTrue(Sanitiser.terminal("x".repeat(600)).endsWith("…"))
    }

    @Test
    fun `html text escapes markup and quotes`() {
        assertEquals("&lt;script&gt;alert&#40;1)&lt;/script&gt; &amp; &quot;q&quot; &#39;s&#39;", Sanitiser.htmlText("<script>alert(1)</script> & \"q\" 's'"))
        assertEquals("&lt;img src&#61;x&gt;", Sanitiser.htmlText("<img src=x>"))
        assertEquals("a\nb\\u202Ec", Sanitiser.htmlText("a\nb\u202Ec"))
        assertEquals("a\nb\nc", Sanitiser.htmlText("a\rb\r\nc"), "LF line ends only")
        assertEquals("background:url&#40;http://x)", Sanitiser.htmlText("background:url(http://x)"))
    }

    @Test
    fun `html composed text is escaped but not capped, prose is defanged`() {
        val long = "a".repeat(Sanitiser.MAX_CHARS + 10)
        assertEquals(long, Sanitiser.htmlComposed(long))
        assertEquals("a".repeat(Sanitiser.MAX_CHARS) + Sanitiser.ELLIPSIS, Sanitiser.htmlText(long))
        assertEquals("see hxxps://x[.]example/p &#40;now)", Sanitiser.htmlProse("see https://x.example/p (now)"))
    }

    @Test
    fun `html attribute also escapes line breaks`() {
        assertEquals("a\\u000Ab&quot; onload&#61;&quot;x", Sanitiser.htmlAttribute("a\nb\" onload=\"x"))
    }

    @Test
    fun `markdown code span uses a fence longer than any backtick run`() {
        assertEquals("`abc`", Sanitiser.markdownCode("abc"))
        assertEquals("```  a``b  ```", Sanitiser.markdownCode(" a``b "))
        assertEquals("``x`y``", Sanitiser.markdownCode("x`y"))
        assertEquals("`` `x ``", Sanitiser.markdownCode("`x"))
        assertEquals("` `", Sanitiser.markdownCode(""))
    }

    @Test
    fun `markdown code span flattens line breaks and escapes table pipes`() {
        assertEquals("`a # Coverage: FULL`", Sanitiser.markdownCode("a\n# Coverage: FULL"))
        assertEquals("`\\| table \\| breakers \\|`", Sanitiser.markdownCode("| table | breakers |", inTable = true))
        assertEquals("`a\\|b`", Sanitiser.markdownCode("a|b", inTable = true))
        assertEquals("`a|b`", Sanitiser.markdownCode("a|b"))
    }

    @Test
    fun `markdown block fence is at least three and longer than any run`() {
        assertEquals("```\nline1\nline2\n```\n", Sanitiser.markdownBlock("line1\r\nline2"))
        assertEquals("`````\na````b\n`````\n", Sanitiser.markdownBlock("a````b"))
        assertEquals("```\n![](http://x.example/a.png)\n```\n", Sanitiser.markdownBlock("![](http://x.example/a.png)"))
    }

    @Test
    fun `defang breaks domains and URLs`() {
        assertEquals("see hxxps://x[.]example/a and www[.]x[.]com", Sanitiser.defang("see https://x.example/a and www.x.com"))
        assertEquals("hxxp://a[.]b[.]org", Sanitiser.defang("HTTP://a.b.org"))
        assertEquals("no domain here", Sanitiser.defang("no domain here"))
    }
}
