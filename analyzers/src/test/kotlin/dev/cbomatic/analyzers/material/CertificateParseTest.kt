package dev.cbomatic.analyzers.material

import dev.cbomatic.analyzers.cert.CertParse
import dev.cbomatic.analyzers.cert.CertificateParser
import dev.cbomatic.analyzers.material.MaterialTestSupport.pemBytes
import dev.cbomatic.analyzers.material.MaterialTestSupport.scanApk
import dev.cbomatic.api.AlgFlag
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.CaRole
import dev.cbomatic.api.CertificateFound
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.Hashing
import dev.cbomatic.api.PublicKeyFound
import dev.cbomatic.api.WorkCounter
import dev.cbomatic.fixtures.CertBuilder
import dev.cbomatic.fixtures.android.FakeContext
import java.math.BigInteger
import java.time.Instant
import java.util.Date
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.cert.X509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

class CertificateParseTest {
    private val limits = FakeContext.DEFAULT_LIMITS
    private val ca = CertBuilder.rsa()

    private fun parse(der: ByteArray) = CertificateParser.parse(der, limits, WorkCounter(20_000))

    /** A certificate for [subjectKey] issued by [ca] with the given extensions (BC builder, test only). */
    private fun issued(subject: String, issuer: String, extensions: List<Extension>, serial: Long = 0x1234_5678L): ByteArray {
        val b = X509v3CertificateBuilder(
            X500Name(issuer), BigInteger.valueOf(serial), Date(1_700_000_000_000L), Date(1_900_000_000_000L), X500Name(subject),
            SubjectPublicKeyInfo.getInstance(CertBuilder.ec().public.encoded),
        )
        extensions.forEach { b.addExtension(it) }
        return b.build(JcaContentSignerBuilder("SHA384withRSA").build(ca.private)).encoded
    }

    @Test
    fun `subject and issuer in RFC 4514, validity, serial, fingerprint, signature algorithm and extensions`() {
        val der = issued(
            "C=IN, O=Example Bank, CN=api.example.in",
            "C=IN, O=Example CA, CN=Example Issuing CA",
            listOf(
                Extension(Extension.basicConstraints, true, BasicConstraints(false).encoded),
                Extension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature or KeyUsage.keyAgreement).encoded),
            ),
        )
        val d = assertIs<CertParse.Ok>(parse(der)).cert.details
        assertEquals("CN=api.example.in,O=Example Bank,C=IN", d.subject)
        assertEquals("CN=Example Issuing CA,O=Example CA,C=IN", d.issuer)
        assertEquals(Instant.ofEpochSecond(1_700_000_000L), d.notBefore)
        assertEquals(Instant.ofEpochSecond(1_900_000_000L), d.notAfter)
        assertEquals("12345678", d.serialHex)
        assertEquals(Hashing.sha256Hex(der), d.sha256)
        assertEquals("SHA384withRSA", d.signatureAlgorithm)
        assertEquals(CaRole.LEAF, d.caRole)
        assertEquals(false, d.selfIssued)
        assertEquals(listOf("2.5.29.15", "2.5.29.19"), d.extensions.map { it.oid })
        assertEquals("digitalSignature, keyAgreement", d.extensions[0].value)
        assertEquals("keyUsage", d.extensions[0].name)
        assertEquals("CA:false", d.extensions[1].value)
        assertTrue(d.extensions.all { it.critical })
    }

    @Test
    fun `RFC 4514 escaping, multi-valued RDN and types without a short name`() {
        val der = issued("C=IN, O=Example\\, Inc.+OU=Mobile, E=pki@example.in", "CN=CA", emptyList())
        val d = assertIs<CertParse.Ok>(parse(der)).cert.details
        // The multi-valued RDN is a DER SET: its members come out in encoded (sorted) order.
        assertEquals("1.2.840.113549.1.9.1=pki@example.in,OU=Mobile+O=Example\\, Inc.,C=IN", d.subject)
    }

    @Test
    fun `root and intermediate CA roles and a long extension value capped at 512 characters`() {
        val root = issued("CN=Root", "CN=Root", listOf(Extension(Extension.basicConstraints, true, BasicConstraints(1).encoded)))
        val inter = issued("CN=Inter", "CN=Root", listOf(Extension(Extension.basicConstraints, true, BasicConstraints(true).encoded)))
        val long = issued("CN=Leaf", "CN=Inter", listOf(Extension(ASN1ObjectIdentifier("1.3.6.1.4.1.99999.7"), false, DEROctetString(ByteArray(600)))))
        val r = assertIs<CertParse.Ok>(parse(root)).cert.details
        assertEquals(CaRole.ROOT, r.caRole)
        assertEquals("CA:true, pathlen:1", r.extensions.single().value)
        assertEquals(CaRole.INTERMEDIATE, assertIs<CertParse.Ok>(parse(inter)).cert.details.caRole)
        val v = assertIs<CertParse.Ok>(parse(long)).cert.details.extensions.single().value
        assertEquals(512, v.length)
        assertTrue(v.endsWith("…"))
    }

    /** The name of the algorithm becomes an `ArgValue.Const`, which holds at most 4096 bytes. */
    @Test
    fun `a signature OID longer than 4096 characters is malformed`() {
        val run = scanApk(mapOf("assets/oid.der" to CertBuilder.longSignatureOid(ca)))
        assertTrue(run.all<CertificateFound>().isEmpty())
        assertEquals(listOf(CertificateParser.MALFORMED), run.codes())
        assertIs<CertParse.Ok>(parse(CertBuilder.longSignatureOid(ca, 2000)))
    }

    @Test
    fun `65 extensions is over the limit of 64`() {
        assertEquals(CertificateParser.TOO_MANY_EXTENSIONS, assertIs<CertParse.Rejected>(parse(CertBuilder.withExtensions(ca, 65))).code)
        assertIs<CertParse.Ok>(parse(CertBuilder.withExtensions(ca, 64)))
    }

    @Test
    fun `cert with 5000 extensions and a 70 KB cert give a limit diagnostic`() {
        val many = CertBuilder.withExtensions(ca, 5000)
        val large = CertBuilder.withLargeExtension(ca, 70 * 1024)
        assertTrue(large.size > 70 * 1024)
        val run = scanApk(
            mapOf(
                "assets/many.der" to many,
                "assets/many.pem" to pemBytes("CERTIFICATE", many),
                "assets/large.der" to large,
                "assets/large.pem" to pemBytes("CERTIFICATE", large),
            ),
        )
        assertTrue(run.all<CertificateFound>().isEmpty())
        val byFile = run.diagnostics.associate { it.affectedFiles.single() to it.code }
        val limitCodes = setOf(CertificateParser.TOO_LARGE, CertificateParser.TOO_MANY_EXTENSIONS, CertificateParser.ASN1_BUDGET)
        assertTrue(byFile.getValue("assets/many.der") in limitCodes)
        assertTrue(byFile.getValue("assets/many.pem") in limitCodes)
        assertEquals(CertificateParser.TOO_LARGE, byFile["assets/large.der"])
        assertEquals(CertificateParser.TOO_LARGE, byFile["assets/large.pem"])
        assertTrue(run.diagnostics.all { it.status == DiagnosticStatus.SKIPPED && it.analyzer == MaterialAnalyzer.ID })
    }

    @Test
    fun `65 extensions inside the size limit give the extension diagnostic through the analyzer`() {
        val run = scanApk(mapOf("res/raw/ext.der" to CertBuilder.withExtensions(ca, 65)))
        assertEquals(listOf(CertificateParser.TOO_MANY_EXTENSIONS), run.codes())
    }

    @Test
    fun `explicit-parameter EC key - certificate kept, key refused without arithmetic`() {
        val der = CertBuilder.cert(CertBuilder.explicitEcSpki(), "CN=Explicit", ca.private, "SHA256withRSA")
        val run = scanApk(mapOf("assets/explicit.der" to der))
        assertEquals(1, run.all<CertificateFound>().size)
        assertTrue(run.all<PublicKeyFound>().isEmpty())
        assertEquals(listOf(MaterialScanner.KEY_UNSUPPORTED), run.codes())
    }

    @Test
    fun `64k-bit RSA key in a certificate is refused by the key limits`() {
        val der = CertBuilder.cert(CertBuilder.hugeRsaSpki(), "CN=Huge", ca.private, "SHA256withRSA")
        val run = scanApk(mapOf("assets/huge.der" to der))
        assertTrue(run.all<PublicKeyFound>().isEmpty())
        assertEquals(listOf(MaterialScanner.KEY_UNSUPPORTED), run.codes())
    }

    @Test
    fun `non-self-issued certificate signature has no key size and no self-signature flag`() {
        val der = issued("CN=Leaf", "CN=Other CA", emptyList())
        val alg = scanApk(mapOf("assets/leaf.cer" to der)).all<AlgorithmUse>().single()
        assertEquals(ArgValue.Const("SHA384withRSA"), alg.rawAlgorithm)
        assertEquals(listOf(AlgFlag.SIGNATURE_CONTEXT), alg.flags)
        assertTrue(alg.params.isEmpty())
    }

    @Test
    fun `self-issued EC certificate carries its curve`() {
        val der = CertBuilder.selfSigned(CertBuilder.ec())
        val alg = scanApk(mapOf("assets/ec.crt" to der)).all<AlgorithmUse>().single()
        assertEquals(ArgValue.Const("SHA256withECDSA"), alg.rawAlgorithm)
        assertEquals(ArgValue.Const("secp256r1"), alg.params["curve"])
    }
}
