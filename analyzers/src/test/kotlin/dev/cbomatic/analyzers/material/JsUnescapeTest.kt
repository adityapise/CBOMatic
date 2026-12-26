package dev.cbomatic.analyzers.material

import dev.cbomatic.analyzers.material.MaterialTestSupport.b64
import dev.cbomatic.analyzers.material.MaterialTestSupport.scanApk
import dev.cbomatic.api.CertificateFound
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.PinFound
import dev.cbomatic.api.PublicKeyFound
import dev.cbomatic.fixtures.CertBuilder
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** §5.5 JS row: unescape (`\n`, `\r`, `\uXXXX`, `\/`), `"+"` joins of adjacent literals, armour-less SPKI/PKCS#8. */
class JsUnescapeTest {
    @Test
    fun `escapes are decoded in one pass`() {
        assertEquals("a\nb\rc/d", JsText.unescape("a\\nb\\rc\\/d"))
        assertEquals("AB", JsText.unescape("\\u0041\\x42"))
        assertEquals("\\n", JsText.unescape("\\\\n"), "an escaped backslash stays a backslash")
        assertEquals("\"'`", JsText.unescape("\\\"\\'\\`"))
        assertEquals("\uD83D\uDE00", JsText.unescape("\\u{1F600}"))
        assertEquals("uZZ", JsText.unescape("\\uZZ"), "a broken escape keeps its letter")
        assertEquals("plain", JsText.unescape("plain"))
    }

    @Test
    fun `a code point escape takes one to six hex digits`() {
        assertEquals("\uDBFF\uDFFF", JsText.unescape("\\u{10FFFF}"))
        assertEquals("u{-1}", JsText.unescape("\\u{-1}"), "a sign is not a hex digit")
        assertEquals("u{+41}", JsText.unescape("\\u{+41}"))
        assertEquals("u{110000}", JsText.unescape("\\u{110000}"), "above U+10FFFF")
        assertEquals("u{}u{0000041}u{4", JsText.unescape("\\u{}\\u{0000041}\\u{4"))
    }

    @Test
    fun `adjacent literals joined by plus become one literal`() {
        assertEquals("x = \"abcd\";", JsText.join("x = \"ab\" + \"cd\";"))
        assertEquals("'ab\ncd'", JsText.unescape(JsText.join("'ab\\n' +\n   'cd'")))
        assertEquals("a + \"b\"", JsText.join("a + \"b\""), "a variable is not a literal")
    }

    @Test
    fun `JS PEM with escaped line breaks and plus joins is a parsed certificate`() {
        val cert = CertBuilder.selfSigned(CertBuilder.ec(), "CN=Js Pem")
        val lines = MaterialTestSupport.pem("CERTIFICATE", cert).trimEnd().lines()
        val js = "var CERT = " + lines.joinToString(" +\n    ") { "\"" + it.replace("/", "\\/") + "\\n\"" } + ";\nmodule.exports = CERT;\n"
        val run = scanApk(mapOf("assets/index.android.bundle" to js.toByteArray()))
        val c = run.all<CertificateFound>().single()
        assertEquals("CN=Js Pem", c.details?.subject)
        assertEquals(Confidence.MEDIUM, c.confidence)
        assertEquals("assets/index.android.bundle", c.loc.file)
        assertTrue(run.diagnostics.isEmpty(), run.codes().toString())
    }

    @Test
    fun `the same PEM in a plain asset is not joined`() {
        val cert = CertBuilder.selfSigned(CertBuilder.ec(), "CN=Js Pem")
        val lines = MaterialTestSupport.pem("CERTIFICATE", cert).trimEnd().lines()
        val js = lines.joinToString(" +\n") { "\"$it\\n\"" }
        assertTrue(scanApk(mapOf("assets/notes.txt" to js.toByteArray())).all<CertificateFound>().isEmpty())
    }

    @Test
    fun `armour-less base64 SPKI split into joined literals in www and public folders is found`() {
        val spki = b64(CertBuilder.ec().public.encoded)
        val js = "const k='${spki.substring(0, 30)}'+'${spki.substring(30, 70)}'\n+'${spki.substring(70)}';"
        listOf("assets/www/js/app.js", "assets/public/main.js", "public/x/y.js").forEach { path ->
            val key = scanApk(mapOf(path to js.toByteArray())).all<PublicKeyFound>().single()
            assertEquals(spki, key.spkiBase64)
            assertEquals(Confidence.MEDIUM, key.confidence)
        }
    }

    @Test
    fun `an armour-less certificate is not a JS candidate, only SPKI and PKCS8 are`() {
        val cert = b64(CertBuilder.selfSigned(CertBuilder.ec(), "CN=Js Bare"))
        assertTrue(scanApk(mapOf("assets/www/a.js" to "x=\"$cert\"".toByteArray())).findings.isEmpty())
    }

    @Test
    fun `a pin string in a JS bundle is found after unescaping`() {
        val pin = "A".repeat(42) + "Q="
        val js = "pins: [\"sha256\\/$pin\"]"
        val p = scanApk(mapOf("assets/index.android.bundle" to js.toByteArray())).all<PinFound>().single()
        assertEquals("sha256", p.alg)
        assertEquals(pin, p.base64)
        assertEquals(JsMaterial.SOURCE_JS, p.source)
    }
}
