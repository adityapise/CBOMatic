package dev.cbomatic.analyzers.pin

import dev.cbomatic.analyzers.pin.OkHttpPinScanTest.Companion.WE1_SHA256
import dev.cbomatic.api.CaRole
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.Location
import dev.cbomatic.api.PinFound
import dev.cbomatic.api.Usage
import java.time.LocalDate
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** A.12 "Use at scan time" (P11b): lookup by algorithm, certificate selection, §5.3 texts, and the bundled file's shape. */
class PinLookupTest {
    private val asOf = LocalDate.of(2027, 1, 15)
    private val spki256 = "E".repeat(43) + "="
    private val spki1 = "F".repeat(27) + "="

    private fun cert(sha: String, notAfter: String, stores: List<String>, role: String = "INTERMEDIATE", label: String = "Example ECC CA 1") =
        """{"certSha256":"$sha","label":"$label","subject":"CN=$label","issuer":"CN=Example Root","notBefore":"2020-01-01T00:00:00Z",""" +
            """"notAfter":"$notAfter","caRole":"$role","stores":[${stores.joinToString(",") { "\"$it\"" }}],"inPublicRootStore":${stores.isNotEmpty()},"expired":false}"""

    private fun db(vararg certs: String): PinDb {
        val header = """{"pindb":1,"snapshotDate":"2026-12-19","sources":[],"records":1,"skipped":0}"""
        val record = """{"spkiSha256b64":"$spki256","spkiSha1b64":"$spki1","keyAlg":"EC","curve":"P-256","keySize":256,"certs":[${certs.joinToString(",")}],""" +
            """"source":"CCADB","licence":"CDLA-Permissive-2.0"}"""
        return PinDb.read("$header\n$record\n".byteInputStream())
    }

    @Test
    fun `a fixture P-256 intermediate pin is matched with role, curve and stores`() {
        val r = PinLookup.lookup("sha256", spki256, asOf, db(cert("aa", "2033-03-01T00:00:00Z", listOf("chrome", "microsoft", "mozilla"))))
        val m = assertNotNull(r.match)
        assertEquals(CaRole.INTERMEDIATE, m.caRole)
        assertEquals("P-256", m.curve)
        assertEquals(listOf("chrome", "microsoft", "mozilla"), m.stores)
        assertEquals("pinned: Example ECC CA 1, ECDSA P-256, role intermediate, in public root store", r.text)
        assertEquals(PinDb.hex(spki256), m.spkiSha256)
        assertEquals(64, m.spkiSha256.length)
    }

    @Test
    fun `sha1 pins look up the SHA-1 hash and never the SHA-256 one`() {
        val d = db(cert("aa", "2033-03-01T00:00:00Z", listOf("mozilla")))
        assertNotNull(PinLookup.lookup("sha1", spki1, asOf, d).match)
        assertNull(PinLookup.lookup("sha1", spki256, asOf, d).match)
        assertNull(PinLookup.lookup("sha256", spki1, asOf, d).match)
    }

    @Test
    fun `selection order is public store, not expired at as-of, latest notAfter, then certSha256`() {
        val notPublic = cert("01", "2040-01-01T00:00:00Z", emptyList())
        val expired = cert("02", "2026-06-01T00:00:00Z", listOf("mozilla"))
        val early = cert("03", "2030-01-01T00:00:00Z", listOf("mozilla"))
        val lateB = cert("05", "2035-01-01T00:00:00Z", listOf("apple"))
        val lateA = cert("04", "2035-01-01T00:00:00Z", listOf("apple"))
        assertEquals("04", PinLookup.lookup("sha256", spki256, asOf, db(notPublic, expired, early, lateB, lateA)).match?.certSha256)
        assertEquals("03", PinLookup.lookup("sha256", spki256, asOf, db(notPublic, expired, early)).match?.certSha256)
        val onlyExpired = PinLookup.lookup("sha256", spki256, asOf, db(notPublic, expired)).match
        assertEquals("02", onlyExpired?.certSha256)
        assertEquals(true, onlyExpired?.expired)
        assertEquals("01", PinLookup.lookup("sha256", spki256, asOf, db(notPublic)).match?.certSha256)
    }

    @Test
    fun `texts for roots, RSA keys and keys outside the public stores`() {
        val root = PinLookup.lookup("sha256", spki256, asOf, db(cert("aa", "2040-01-01T00:00:00Z", emptyList(), role = "ROOT", label = "Private Root")))
        assertEquals("pinned: Private Root, ECDSA P-256, role root, not in a public root store", root.text)
        val rsa = assertNotNull(root.match).copy(keyAlg = "RSA", curve = null, keySize = 4096)
        assertEquals("RSA-4096", PinLookup.keyText(rsa))
    }

    @Test
    fun `an unknown pin gets the unknown-pin text and no match`() {
        val r = PinLookup.lookup("sha256", "Z".repeat(43) + "=", asOf)
        assertNull(r.match)
        assertEquals(
            "pinned key unknown (likely leaf or private CA). If this is a leaf key, renewal under shorter certificate lifetimes " +
                "(CA/B SC-081) must keep the key or ship a backup pin first.",
            r.text,
        )
    }

    @Test
    fun `resolveAll fills only pins and keeps order`() {
        val pin = PinFound(Location("f", null, null), null, Usage.CONFIG, Confidence.MEDIUM, "t", "sha256", WE1_SHA256, emptyList(), "nsc", null, "s", 1)
        val out = PinLookup.resolveAll(listOf(pin, pin.copy(base64 = "Z".repeat(43) + "=")), asOf)
        assertEquals("WE1", (out[0] as PinFound).pinDb?.match?.label)
        assertEquals(PinLookup.UNKNOWN_TEXT, (out[1] as PinFound).pinDb?.text)
    }

    @Test
    fun `the bundled WE1 pin is a public P-256 intermediate in all four stores`() {
        val r = PinLookup.lookup("sha256", WE1_SHA256, asOf)
        val m = assertNotNull(r.match)
        assertEquals(CaRole.INTERMEDIATE, m.caRole)
        assertEquals("EC", m.keyAlg)
        assertEquals(256, m.keySize)
        assertEquals(listOf("apple", "chrome", "microsoft", "mozilla"), m.stores)
        assertEquals("pinned: WE1, ECDSA P-256, role intermediate, in public root store", r.text)
        val sha1 = assertNotNull(PinDb.bundled.find("sha256", WE1_SHA256)).spkiSha1b64
        assertEquals(m.certSha256, PinLookup.lookup("sha1", sha1, asOf).match?.certSha256)
    }

    @Test
    fun `the bundled pin-db is sorted, has unique SPKIs and the header count equals the lines minus one`() {
        val lines = PinDb::class.java.getResourceAsStream(PinDb.RESOURCE)!!.bufferedReader(Charsets.UTF_8).readLines()
        val header = Json.parseToJsonElement(lines.first()).jsonObject
        assertEquals(lines.size - 1, header.getValue("records").jsonPrimitive.int)
        assertEquals(LocalDate.of(2026, 12, 19), PinDb.bundled.snapshotDate)
        val keys = lines.drop(1).map { Json.parseToJsonElement(it).jsonObject.getValue("spkiSha256b64").jsonPrimitive.content }
        assertEquals(keys.sorted(), keys)
        assertEquals(keys.size, keys.toSet().size)
        lines.drop(1).forEach { line ->
            val certs = PinDb.parse(line).certs.map { it.certSha256 }
            assertEquals(certs.sorted(), certs)
        }
        assertEquals(PinDb.bundled.size, keys.size)
    }

    @Test
    fun `a header count that does not match the records is rejected`() {
        val bad = """{"pindb":1,"snapshotDate":"2026-12-19","sources":[],"records":2,"skipped":0}""" + "\n"
        assertFailsWith<IllegalStateException> { PinDb.read(bad.byteInputStream()) }
        assertTrue(PinDb.EMPTY.find("sha256", WE1_SHA256) == null)
    }
}
