package dev.cbomatic.tools.pindb

import java.math.BigInteger
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.util.Base64
import java.util.Date
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.jupiter.api.io.TempDir

/** A.12 builder on tiny fixture CSVs written by the test (keys and certificates made in code; never the network). */
class PinDbBuilderTest {
    private class Ca(val name: String, val keys: KeyPair, val der: ByteArray) {
        val fp: String = sha256(der).uppercase()
        val spkiB64: String = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(keys.public.encoded))
    }

    private fun ec(curve: String) = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair()

    private fun rsa() = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()

    private fun cert(subject: String, keys: KeyPair, issuer: String, signer: KeyPair, notAfter: String, serial: Long): ByteArray {
        val alg = if (signer.private.algorithm == "EC") "SHA256withECDSA" else "SHA256withRSA"
        val b = JcaX509v3CertificateBuilder(
            X500Name(issuer), BigInteger.valueOf(serial), Date.from(Instant.parse("2020-01-01T00:00:00Z")),
            Date.from(Instant.parse(notAfter)), X500Name(subject), keys.public,
        )
        return b.build(JcaContentSignerBuilder(alg).build(signer.private)).encoded
    }

    private class Fixture(val dir: Path, val root: Ca, val inter: Ca, val cross: Ca, val revoked: Ca, val rsaRoot: Ca)

    private fun q(s: String) = "\"" + s.replace("\"", "\"\"") + "\""

    private fun csv(head: List<String>, rows: List<List<String>>) = (listOf(head) + rows).joinToString("") { r -> r.joinToString(",") { q(it) } + "\r\n" }

    private fun pem(der: ByteArray) = "-----BEGIN CERTIFICATE-----\n" + Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(der) + "\n-----END CERTIFICATE-----"

    private fun fixture(dir: Path): Fixture {
        val rootKeys = ec("secp256r1")
        val rsaKeys = rsa()
        val interKeys = ec("secp256r1")
        val revKeys = ec("secp384r1")
        val root = Ca("Example ECC Root", rootKeys, cert("CN=Example ECC Root,O=Example", rootKeys, "CN=Example ECC Root,O=Example", rootKeys, "2040-01-01T00:00:00Z", 1))
        val rsaRoot = Ca("Old RSA Root", rsaKeys, cert("CN=Old RSA Root", rsaKeys, "CN=Old RSA Root", rsaKeys, "2038-01-01T00:00:00Z", 2))
        val inter = Ca("Example ECC CA 1", interKeys, cert("CN=Example ECC CA 1,O=Example", interKeys, "CN=Example ECC Root,O=Example", rootKeys, "2033-03-01T00:00:00Z", 3))
        val cross = Ca("Example ECC CA 1", interKeys, cert("CN=Example ECC CA 1,O=Example", interKeys, "CN=Old RSA Root", rsaKeys, "2031-01-01T00:00:00Z", 4))
        val revoked = Ca("Revoked CA", revKeys, cert("CN=Revoked CA", revKeys, "CN=Example ECC Root,O=Example", rootKeys, "2024-01-01T00:00:00Z", 5))
        val missing = "AB".repeat(32)
        val broken = "CD".repeat(32)

        val pemHead = listOf("SHA-256 Fingerprint", "X.509 Certificate (PEM)")
        Files.writeString(dir.resolve("pems a.csv"), csv(pemHead, listOf(root, rsaRoot).map { listOf(it.fp, pem(it.der)) }))
        Files.writeString(dir.resolve("pems b.csv"), csv(pemHead, listOf(inter, cross, revoked).map { listOf(it.fp, pem(it.der)) } + listOf(listOf(broken, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"))))
        val recHead = listOf("CA Owner", "Certificate Name", "Certificate Record Type", "Apple Status", "Chrome Status", "Microsoft Status", "Mozilla Status",
            "Revocation Status", "SHA-256 Fingerprint", "Parent SHA-256 Fingerprint")
        fun rec(name: String, type: String, st: List<String>, rev: String, fp: String, parent: String) = listOf("Owner", name, type) + st + listOf(rev, fp, parent)
        val inter4 = listOf("Trusted", "Trusted", "Trusted", "Trusted")
        Files.writeString(dir.resolve("records.csv"), csv(recHead, listOf(
            rec(root.name, "Root Certificate", listOf("Not Included", "Included", "Removed", "Included"), "", root.fp, ""),
            rec(rsaRoot.name, "Root Certificate", listOf("Not Included", "Not Included", "Included", "Not Included"), "", rsaRoot.fp, ""),
            rec(inter.name, "Intermediate Certificate", inter4, "Not Revoked", inter.fp, root.fp),
            rec(cross.name, "Intermediate Certificate", inter4, "Not Revoked", cross.fp, rsaRoot.fp),
            rec(revoked.name, "Intermediate Certificate", inter4, "Revoked", revoked.fp, root.fp),
            rec("No Pem CA", "Intermediate Certificate", inter4, "Not Revoked", missing, root.fp),
            rec("Broken CA", "Intermediate Certificate", inter4, "Not Revoked", broken, root.fp),
        )))
        val spkiHex = sha256(rootKeys.public.encoded).uppercase()
        Files.writeString(dir.resolve("tls.csv"), csv(listOf("CA Owner", "Certificate Name", "SHA-256 Fingerprint", "SPKI SHA256", "Mozilla Constrained"),
            listOf(listOf("Owner", root.name, root.fp, spkiHex, "false"))))
        writeSources(dir, emptyMap())
        return Fixture(dir, root, inter, cross, revoked, rsaRoot)
    }

    private fun writeSources(dir: Path, override: Map<String, String>) {
        val files = listOf("pems" to "pems a.csv", "pems" to "pems b.csv", "records" to "records.csv", "tls-roots" to "tls.csv")
        val entries = files.joinToString(",\n") { (role, f) ->
            val hash = override[f] ?: sha256(Files.readAllBytes(dir.resolve(f))).uppercase()
            """{"role":"$role","name":"fixture $f","file":"$f","url":"https://example.invalid/$f","retrieved":"2026-12-19","sha256":"$hash"}"""
        }
        Files.writeString(dir.resolve("sources.json"), "{\"snapshotDate\":\"2026-12-19\",\"sources\":[\n$entries\n]}\n")
    }

    @Test
    fun `two runs on the same input write byte-identical pin-db and NOTICE`(@TempDir tmp: Path) {
        val f = fixture(Files.createDirectory(tmp.resolve("ccadb")))
        BuildPinDb.write(f.dir, tmp.resolve("a"), null)
        BuildPinDb.write(f.dir, tmp.resolve("b"), null)
        assertContentEquals(Files.readAllBytes(tmp.resolve("a/pindb.jsonl")), Files.readAllBytes(tmp.resolve("b/pindb.jsonl")))
        assertContentEquals(Files.readAllBytes(tmp.resolve("a/NOTICE")), Files.readAllBytes(tmp.resolve("b/NOTICE")))
        val text = Files.readString(tmp.resolve("a/pindb.jsonl"))
        assertFalse('\r' in text)
        assertTrue(text.endsWith("\n"))
    }

    @Test
    fun `one record per SPKI, sorted, with roles, stores, revocation, expiry and skipped counts`(@TempDir tmp: Path) {
        val f = fixture(tmp)
        val out = BuildPinDb.build(f.dir, null)
        val lines = out.jsonl.trimEnd('\n').split('\n').map { Json.parseToJsonElement(it).jsonObject }
        val header = lines.first()
        assertEquals(1, header.getValue("pindb").jsonPrimitive.int)
        assertEquals("2026-12-19", header.getValue("snapshotDate").jsonPrimitive.content)
        assertEquals(lines.size - 1, header.getValue("records").jsonPrimitive.int)
        assertEquals(4, header.getValue("records").jsonPrimitive.int)
        assertEquals(2, header.getValue("skipped").jsonPrimitive.int)
        assertEquals(mapOf("pem-unparsable" to 1, "record-without-pem" to 1), out.stats.skipped)
        assertEquals(4, header.getValue("sources").jsonArray.size)
        val records = lines.drop(1)
        val keys = records.map { it.getValue("spkiSha256b64").jsonPrimitive.content }
        assertEquals(keys.sorted(), keys)

        val inter = records.single { it.getValue("spkiSha256b64").jsonPrimitive.content == f.inter.spkiB64 }
        assertEquals("EC", inter.getValue("keyAlg").jsonPrimitive.content)
        assertEquals("P-256", inter.getValue("curve").jsonPrimitive.content)
        assertEquals(256, inter.getValue("keySize").jsonPrimitive.int)
        assertEquals("CDLA-Permissive-2.0", inter.getValue("licence").jsonPrimitive.content)
        val certs = inter.getValue("certs").jsonArray.map { it.jsonObject }
        assertEquals(listOf(f.inter.fp, f.cross.fp).map { it.lowercase() }.sorted(), certs.map { it.getValue("certSha256").jsonPrimitive.content })
        val viaRoot = certs.single { it.getValue("certSha256").jsonPrimitive.content == f.inter.fp.lowercase() }
        assertEquals("INTERMEDIATE", viaRoot.getValue("caRole").jsonPrimitive.content)
        assertEquals(listOf("chrome", "mozilla"), viaRoot.getValue("stores").jsonArray.map { it.jsonPrimitive.content })
        assertTrue(viaRoot.getValue("inPublicRootStore").jsonPrimitive.boolean)
        // RFC 4514 prints the RDNs last to first: the DER order here is CN, O.
        assertEquals("O=Example,CN=Example ECC CA 1", viaRoot.getValue("subject").jsonPrimitive.content)
        assertEquals("2033-03-01T00:00:00Z", viaRoot.getValue("notAfter").jsonPrimitive.content)
        // The cross-certificate chains to a root that is not a TLS root: no stores.
        val viaRsa = certs.single { it.getValue("certSha256").jsonPrimitive.content == f.cross.fp.lowercase() }
        assertEquals(0, viaRsa.getValue("stores").jsonArray.size)

        fun only(ca: Ca) = records.single { it.getValue("spkiSha256b64").jsonPrimitive.content == ca.spkiB64 }.getValue("certs").jsonArray.single().jsonObject
        assertEquals("ROOT", only(f.root).getValue("caRole").jsonPrimitive.content)
        assertEquals(listOf("chrome", "mozilla"), only(f.root).getValue("stores").jsonArray.map { it.jsonPrimitive.content })
        assertEquals(0, only(f.rsaRoot).getValue("stores").jsonArray.size)
        assertFalse(only(f.revoked).getValue("inPublicRootStore").jsonPrimitive.boolean)
        assertTrue(only(f.revoked).getValue("expired").jsonPrimitive.boolean)
        val revokedRecord = records.single { it.getValue("spkiSha256b64").jsonPrimitive.content == f.revoked.spkiB64 }
        assertEquals("P-384", revokedRecord.getValue("curve").jsonPrimitive.content)
        val rsaRecord = records.single { it.getValue("spkiSha256b64").jsonPrimitive.content == f.rsaRoot.spkiB64 }
        assertEquals(2048, rsaRecord.getValue("keySize").jsonPrimitive.int)
        assertFalse("curve" in rsaRecord)
        val sha1 = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-1").digest(f.rsaRoot.keys.public.encoded))
        assertEquals(sha1, rsaRecord.getValue("spkiSha1b64").jsonPrimitive.content)
        assertEquals(1, out.stats.p256PublicIntermediates)
        assertEquals(2, out.stats.p256PublicCas)
    }

    @Test
    fun `the NOTICE has the attribution, snapshot date, licence URL and the no-endorsement line`(@TempDir tmp: Path) {
        val notice = BuildPinDb.build(fixture(tmp).dir, "LICENCE TEXT\r\nline 2\r\n").notice
        assertTrue("Common CA Database (CCADB)" in notice)
        assertTrue("Snapshot date: 2026-12-19." in notice)
        assertTrue("https://cdla.dev/permissive-2-0/" in notice)
        assertTrue("No endorsement by CCADB or its members is implied." in notice)
        assertTrue(notice.endsWith("LICENCE TEXT\nline 2\n"))
        assertFalse('\r' in notice)
    }

    @Test
    fun `a file whose SHA-256 differs from sources json is refused`(@TempDir tmp: Path) {
        val f = fixture(tmp)
        writeSources(f.dir, mapOf("records.csv" to "00".repeat(32)))
        assertFailsWith<IllegalArgumentException> { BuildPinDb.build(f.dir, null) }
    }

    @Test
    fun `a TLS report SPKI that differs from the computed one stops the build`(@TempDir tmp: Path) {
        val f = fixture(tmp)
        val tls = Files.readString(f.dir.resolve("tls.csv"))
        Files.writeString(f.dir.resolve("tls.csv"), tls.replace(sha256(f.root.keys.public.encoded).uppercase(), "EE".repeat(32)))
        writeSources(f.dir, emptyMap())
        assertFailsWith<IllegalStateException> { BuildPinDb.build(f.dir, null) }
    }

    @Test
    fun `a file name with a path in sources json is refused`(@TempDir tmp: Path) {
        val f = fixture(tmp)
        val s = Files.readString(f.dir.resolve("sources.json")).replace("\"file\":\"tls.csv\"", "\"file\":\"../tls.csv\"")
        Files.writeString(f.dir.resolve("sources.json"), s)
        assertFailsWith<IllegalArgumentException> { BuildPinDb.build(f.dir, null) }
    }

    private companion object {
        fun sha256(b: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }
    }
}
