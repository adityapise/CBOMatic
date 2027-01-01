package dev.cbomatic.analyzers.material

import dev.cbomatic.analyzers.material.MaterialTestSupport.scanApk
import dev.cbomatic.analyzers.material.MaterialTestSupport.scanDex
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.Hashing
import dev.cbomatic.api.PrivateKeyFound
import dev.cbomatic.api.PublicKeyFound
import dev.cbomatic.fixtures.CertBuilder
import dev.cbomatic.fixtures.android.DexBuilder
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.interfaces.RSAPrivateCrtKey
import java.security.interfaces.RSAPublicKey
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** F02c points 4 and 5: RSA keys written as JWK or XML `RSAKeyValue`, in files and DEX strings. */
class RsaTextKeyTest {
    private val sizes = listOf(512, 1024, 2048)
    private val keys: Map<Int, KeyPair> = sizes.associateWith { bits ->
        KeyPairGenerator.getInstance("RSA").apply { initialize(bits) }.generateKeyPair()
    }

    private fun bytes(n: BigInteger): ByteArray = n.toByteArray().let { if (it.size > 1 && it[0].toInt() == 0) it.copyOfRange(1, it.size) else it }

    private fun url(n: BigInteger): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes(n))

    private fun std(n: BigInteger): String = Base64.getEncoder().encodeToString(bytes(n))

    private fun pub(k: KeyPair) = k.public as RSAPublicKey

    private fun priv(k: KeyPair) = k.private as RSAPrivateCrtKey

    private fun jwk(k: KeyPair, private: Boolean): String {
        val head = """"kty":"RSA","n":"${url(pub(k).modulus)}","e":"${url(pub(k).publicExponent)}""""
        if (!private) return "{$head}"
        val p = priv(k)
        return """{$head,"d":"${url(p.privateExponent)}","p":"${url(p.primeP)}","q":"${url(p.primeQ)}"}"""
    }

    private fun xml(k: KeyPair, private: Boolean): String {
        val head = "<Modulus>${std(pub(k).modulus)}</Modulus><Exponent>${std(pub(k).publicExponent)}</Exponent>"
        val p = priv(k)
        val rest = if (private) "<P>${std(p.primeP)}</P><Q>${std(p.primeQ)}</Q><D>${std(p.privateExponent)}</D>" else ""
        return "<RSAKeyValue>$head$rest</RSAKeyValue>"
    }

    private fun secrets(k: KeyPair): List<String> {
        val p = priv(k)
        return listOf(p.privateExponent, p.primeP, p.primeQ).flatMap { listOf(url(it), std(it), it.toString(16), it.toString()) }
    }

    private fun smali(s: String) = s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n")

    private fun dex(text: String) = scanDex(DexBuilder.cls("Lcom/bank/T;", body = "const-string v0, \"${smali(text)}\"\nreturn-void"))

    private fun file(text: String) = scanApk(mapOf("assets/key.txt" to text.toByteArray()))

    private fun expectPublic(run: MaterialRun, k: KeyPair, why: String) {
        val f = run.all<PublicKeyFound>().single()
        assertEquals(Base64.getEncoder().encodeToString(k.public.encoded), f.spkiBase64, why)
        assertTrue(run.all<PrivateKeyFound>().isEmpty(), why)
    }

    private fun expectPrivate(run: MaterialRun, k: KeyPair, label: String, confidence: Confidence) {
        val f = run.all<PrivateKeyFound>().single()
        val bits = pub(k).modulus.bitLength()
        assertEquals("RSA", f.keyType)
        assertEquals(bits, f.size)
        assertEquals(Hashing.sha256Hex(k.public.encoded), f.derivedSpkiSha256)
        assertEquals(confidence, f.confidence)
        assertTrue(f.loc.symbol!!.endsWith("$label<redacted: RSA $bits-bit private key>"), f.loc.symbol)
        assertTrue(run.all<PublicKeyFound>().isEmpty())
        val out = run.serialised()
        secrets(k).forEach { assertFalse(out.contains(it), "private value in output") }
    }

    @Test
    fun `public JWK in a file`() = keys.forEach { (bits, k) -> expectPublic(file(jwk(k, false)), k, "$bits") }

    @Test
    fun `private JWK in a file`() = keys.values.forEach { expectPrivate(file(jwk(it, true)), it, "JWK #1 ", Confidence.HIGH) }

    @Test
    fun `public JWK in a DEX string`() = keys.forEach { (bits, k) -> expectPublic(dex(jwk(k, false)), k, "$bits") }

    @Test
    fun `private JWK in a DEX string`() = keys.values.forEach { expectPrivate(dex(jwk(it, true)), it, "->m()V ", Confidence.MEDIUM) }

    @Test
    fun `public XML key in a file`() = keys.forEach { (bits, k) -> expectPublic(file(xml(k, false)), k, "$bits") }

    @Test
    fun `private XML key in a file`() = keys.values.forEach { expectPrivate(file(xml(it, true)), it, "XML RSAKeyValue #1 ", Confidence.HIGH) }

    @Test
    fun `public XML key in a DEX string`() = keys.forEach { (bits, k) -> expectPublic(dex(xml(k, false)), k, "$bits") }

    @Test
    fun `private XML key in a DEX string`() = keys.values.forEach { expectPrivate(dex(xml(it, true)), it, "->m()V ", Confidence.MEDIUM) }

    @Test
    fun `a JWK set, a nested object, a BOM, a prolog, a prefix and wrapped base64 are read`() {
        val k = keys.getValue(1024)
        val set = "\uFEFF {\n \"keys\" : [ {\"kty\":\"EC\",\"crv\":\"P-256\"}, {\"use\":\"sig\",\"x\":[1,-2.5e3,true,null]," + jwk(k, false).drop(1) + " ] }\n"
        expectPublic(file(set), k, "set")
        val wrapped = std(pub(k).modulus).chunked(20).joinToString("\n   ")
        val doc = "\uFEFF<?xml version=\"1.0\"?>\n<!-- key -->\n<ds:KeyValue xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" a='>'>\n <ds:RSAKeyValue>\n" +
            "  <ds:Modulus>\n   $wrapped\n  </ds:Modulus>\n  <ds:Exponent>AQAB</ds:Exponent>\n <x/></ds:RSAKeyValue>\n</ds:KeyValue>\n"
        expectPublic(file(doc), k, "xml")
    }

    @Test
    fun `a removed private value leaves the public key`() {
        val k = keys.getValue(1024)
        for (junk in listOf("REDACTED", "***", "removed", "", "<your private exponent goes here>", "A".repeat(40) + "!", "x".repeat(172), "x".repeat(170) + "==")) {
            val json = jwk(k, false).dropLast(1) + ",\"d\":\"$junk\",\"p\":\"$junk\",\"qi\":\"${url(priv(k).crtCoefficient)}\"}"
            expectPublic(file(json), k, "JWK $junk")
            val escaped = junk.replace("<", "&lt;").replace(">", "&gt;")
            val doc = xml(k, false).replace("</RSAKeyValue>", "<D>$escaped</D><P>$escaped</P></RSAKeyValue>")
            expectPublic(file(doc), k, "XML $junk")
        }
    }

    @Test
    fun `padding written as a JSON escape is read`() {
        val k = keys.getValue(1024)
        val e = "\"e\":\"${url(pub(k).publicExponent)}\""
        val padded = jwk(k, false).replace(e, e.dropLast(1) + "\\u003d\"")
        expectPublic(file(padded), k, "escaped padding of e")
        val d = url(priv(k).privateExponent) + "\\u003d\\u003d"
        expectPrivate(file(padded.dropLast(1) + ",\"d\":\"$d\"}"), k, "JWK #1 ", Confidence.HIGH)
    }

    @Test
    fun `placeholders take no room from the keys behind them`() {
        val k = keys.getValue(1024)
        val placeholder = "{\"kty\":\"RSA\",\"n\":\"AQAB\",\"e\":\"AQAB\"}"
        val full = file(placeholder).ctx.objectLimits.certificatesPerEntry
        val set = (List(full) { placeholder } + jwk(k, false)).joinToString(",", "[", "]")
        val run = file(set)
        expectPublic(run, k, "behind placeholders")
        assertEquals(listOf(MaterialScanner.TOO_MANY), run.codes())
    }

    @Test
    fun `a key with only d is private`() {
        val k = keys.getValue(1024)
        expectPrivate(file(onlyD(k)), k, "JWK #1 ", Confidence.HIGH)
    }

    private fun onlyD(k: KeyPair) = jwk(k, false).dropLast(1) + ",\"d\":\"${url(priv(k).privateExponent)}\"}"

    @Test
    fun `an escaped member name does not hide the private key`() {
        val k = keys.getValue(1024)
        val only = onlyD(k)
        expectPrivate(file(only.replace("\"d\"", "\"\\u0064\"")), k, "JWK #1 ", Confidence.HIGH)
        expectPrivate(file(only.replace("\"n\"", "\"\\u006E\"")), k, "JWK #1 ", Confidence.HIGH)
    }

    @Test
    fun `CDATA holds a private value or a modulus`() {
        val k = keys.getValue(1024)
        val d = priv(k).privateExponent
        val cdata = xml(k, false).replace("</RSAKeyValue>", "<D>\n <![CDATA[${std(d)}]]>\n</D></RSAKeyValue>")
        expectPrivate(file(cdata), k, "XML RSAKeyValue #1 ", Confidence.HIGH)
        val n = std(pub(k).modulus)
        expectPublic(file(xml(k, false).replace(n, "<![CDATA[$n]]>")), k, "CDATA modulus")
        nothing(xml(k, false).replace(n, "x<![CDATA[$n]]>"), "text beside CDATA")
    }

    @Test
    fun `a document below the depth cap that names RSA says so, one without the name stays silent`() {
        val k = keys.getValue(512)
        val json = "{\"key\":" + jwk(k, true) + ",\"x\":" + "[".repeat(80) + "]".repeat(80) + "}"
        val doc = "<r>" + xml(k, true) + "<a>".repeat(80) + "</a>".repeat(80) + "</r>"
        for (text in listOf(json, doc)) {
            assertEquals(listOf(WalkStatus.TOO_DEEP.code), file(text).codes())
            assertEquals(listOf(WalkStatus.TOO_DEEP.code), dex(text).codes())
        }
        for (text in listOf("[".repeat(80) + "]".repeat(80), "<a>".repeat(80) + "</a>".repeat(80))) {
            assertEquals(emptyList(), file(text).codes())
        }
    }

    @Test
    fun `a private value in the other base64 alphabet is private`() {
        val k = keys.getValue(1024)
        val bytes = ByteArray(128) { -5 }
        val standard = Base64.getEncoder().encodeToString(bytes)
        val urlSafe = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
        assertTrue('+' in standard && '/' in standard && '-' in urlSafe && '_' in urlSafe)
        for (d in listOf(standard, standard.replace("/", "\\/"))) {
            expectPrivate(file(jwk(k, false).dropLast(1) + ",\"d\":\"$d\"}"), k, "JWK #1 ", Confidence.HIGH)
        }
        expectPrivate(file(xml(k, false).replace("</RSAKeyValue>", "<D>$urlSafe</D></RSAKeyValue>")), k, "XML RSAKeyValue #1 ", Confidence.HIGH)
    }

    private fun nothing(text: String, why: String) {
        for (run in listOf(file(text), dex(text))) {
            assertTrue(run.findings.none { it is PublicKeyFound || it is PrivateKeyFound }, why)
        }
    }

    @Test
    fun `no hit for other key types, comments, text around the key and wrong forms`() {
        val k = keys.getValue(1024)
        val good = jwk(k, false)
        val n = url(pub(k).modulus)
        nothing(good.replace("\"RSA\"", "\"EC\""), "EC")
        nothing(good.replace("\"kty\":\"RSA\",", ""), "no kty")
        nothing("// $good", "line comment")
        nothing("/* $good */\n{}", "block comment")
        nothing("{\"a\":1 /* $good */}", "comment inside")
        nothing("Example: $good and more text", "normal text")
        nothing("{\"help\":\"${good.replace("\"", "\\\"")}\"}", "inside a string")
        nothing(good.dropLast(1), "cut off")
        nothing(good.replace(n, n.take(40)), "short modulus")
        nothing(good.replace(n, "$n!!"), "not base64url")
        nothing(good.replace(n, "<your modulus here>".repeat(8)), "placeholder")
        nothing(good.replace(n, url(pub(k).modulus.clearBit(0))), "even modulus")
        nothing(good.replace("\"AQAB\"", "\"AQAA\""), "even exponent")
        nothing(good.replace("\"$n\"", "12345"), "number")
    }

    @Test
    fun `no hit for damaged XML, a DOCTYPE, entities and a commented key`() {
        val k = keys.getValue(1024)
        val good = xml(k, false)
        val n = std(pub(k).modulus)
        nothing(good.removeSuffix("</RSAKeyValue>"), "cut off")
        nothing(good.replace("</Modulus>", "</Exponent>"), "wrong end tag")
        nothing("<!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>$good", "DOCTYPE")
        nothing("<r><!ENTITY x \"y\">$good</r>", "ENTITY")
        nothing(good.replace(n, "&x;$n"), "entity in the modulus")
        nothing("<r><!-- $good --></r>", "comment")
        nothing("<r><![CDATA[$good]]></r>", "CDATA")
        nothing("Send $good to us", "normal text")
        nothing("$good trailing", "text after")
        nothing(good.replace(n, "MODULUS".repeat(20) + "!"), "placeholder")
        nothing(good.replace(n, "<v>$n</v>"), "element inside")
        nothing(good.replace("Modulus", "Modulo"), "other name")
    }

    @Test
    fun `a modulus or exponent above the limits is refused before it is used`() {
        val huge = "A".repeat(1) + "_".repeat(2_000_000) + "w"
        val run = file("""{"kty":"RSA","n":"$huge","e":"AQAB"}""")
        assertTrue(run.findings.isEmpty())
        assertEquals(listOf(MaterialScanner.KEY_UNSUPPORTED), run.codes())
        val above = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(3000) { -1 })
        val d = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(1000) { -1 })
        val over = file("""{"kty":"RSA","n":"$above","e":"AQAB","d":"$d"}""")
        assertEquals(null, over.all<PrivateKeyFound>().single().size)
        assertEquals(listOf(MaterialScanner.KEY_UNSUPPORTED), over.codes())
    }

    @Test
    fun `hostile documents are cheap - many braces, deep nesting and thousands of keys`() {
        val started = System.nanoTime()
        for (text in listOf(
            "{".repeat(2_000_000), "[".repeat(2_000_000), "{\"a\":".repeat(300_000), "<a>".repeat(600_000),
            "<".repeat(2_000_000), "<a " + "b='' ".repeat(400_000), "<a>" + "<b/>".repeat(500_000),
            "[" + "{},".repeat(600_000) + "{}]", "<r>" + "<!---->".repeat(300_000),
        )) {
            assertTrue(scanApk(mapOf("assets/a.json" to text.toByteArray())).findings.isEmpty())
        }
        val one = jwk(keys.getValue(512), false)
        val many = scanApk(mapOf("assets/many.json" to List(5000) { one }.joinToString(",", "[", "]").toByteArray()))
        assertTrue(many.findings.size in 1..many.ctx.objectLimits.certificatesPerEntry)
        assertEquals(listOf(MaterialScanner.TOO_MANY), many.codes())
        assertTrue(System.nanoTime() - started < 60_000_000_000L)
    }
}
