package dev.cbomatic.analyzers.material

import dev.cbomatic.analyzers.material.MaterialTestSupport.pem
import dev.cbomatic.analyzers.material.MaterialTestSupport.pemBytes
import dev.cbomatic.analyzers.material.MaterialTestSupport.scanApk
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.EntropyClass
import dev.cbomatic.api.Hashing
import dev.cbomatic.api.PrivateKeyFound
import dev.cbomatic.api.PublicKeyFound
import dev.cbomatic.api.SecretValues
import dev.cbomatic.fixtures.CertBuilder
import dev.cbomatic.fixtures.android.FakeContext
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.interfaces.RSAPrivateCrtKey
import java.util.Base64
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo
import org.bouncycastle.asn1.sec.ECPrivateKey
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import org.bouncycastle.asn1.pkcs.RSAPrivateKey as Pkcs1PrivateKey
import java.security.interfaces.DSAPrivateKey as JcaDsaPrivateKey
import java.security.interfaces.DSAPublicKey as JcaDsaPublicKey

class PrivateKeyRedactionTest {
    private fun spkiSha(kp: KeyPair) = Hashing.sha256Hex(kp.public.encoded)

    @Test
    fun `leak canary - RSA private key PEM in assets gives only the derived public key hash`() {
        val kp = CertBuilder.rsa()
        val priv = kp.private as RSAPrivateCrtKey
        val pemText = pem("PRIVATE KEY", kp.private.encoded)
        val run = scanApk(mapOf("assets/private.pem" to pemText.toByteArray()))

        val f = run.all<PrivateKeyFound>().single()
        assertEquals("RSA", f.keyType)
        assertEquals(2048, f.size)
        assertEquals(spkiSha(kp), f.derivedSpkiSha256)
        assertEquals(Confidence.HIGH, f.confidence)
        assertEquals("PEM PRIVATE KEY #1 <redacted: RSA 2048-bit private key>", f.loc.symbol)
        assertEquals(1, run.findings.size, "no public key, certificate or other finding carries key material")

        val out = run.serialised()
        val body = pemText.lines().filter { it.isNotEmpty() && !it.startsWith("-----") }
        assertFalse(out.contains(body.joinToString("")), "PEM body")
        body.forEach { line -> assertFalse(out.contains(line), "PEM base64 line") }
        val d = priv.privateExponent
        val needles = listOf(
            d.toString(10), d.toString(16), Base64.getEncoder().encodeToString(d.toByteArray()),
            priv.primeP.toString(16), priv.primeQ.toString(16), Base64.getEncoder().encodeToString(kp.private.encoded),
        )
        needles.forEach { assertFalse(out.contains(it), "private value in output") }
    }

    @Test
    fun `PKCS1, SEC1, PKCS8 EC, DSA and Ed25519 private keys derive the matching public key`() {
        val rsa = CertBuilder.rsa()
        val p = rsa.private as RSAPrivateCrtKey
        val pkcs1 = Pkcs1PrivateKey(p.modulus, p.publicExponent, p.privateExponent, p.primeP, p.primeQ, p.primeExponentP, p.primeExponentQ, p.crtCoefficient).encoded

        val ec = CertBuilder.ec()
        val d = ECPrivateKey.getInstance(PrivateKeyInfo.getInstance(ec.private.encoded).parsePrivateKey()).key
        val sec1 = ECPrivateKey(256, d, ASN1ObjectIdentifier("1.2.840.10045.3.1.7")).encoded

        val dsa = CertBuilder.dsa()
        val dp = (dsa.public as JcaDsaPublicKey).params
        val openSslDsa = DERSequence(
            arrayOf(ASN1Integer(0), ASN1Integer(dp.p), ASN1Integer(dp.q), ASN1Integer(dp.g), ASN1Integer((dsa.public as JcaDsaPublicKey).y), ASN1Integer((dsa.private as JcaDsaPrivateKey).x)),
        ).encoded

        val ed = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()

        val run = scanApk(
            mapOf(
                "assets/rsa1.pem" to pemBytes("RSA PRIVATE KEY", pkcs1),
                "assets/ec1.pem" to pemBytes("EC PRIVATE KEY", sec1),
                "assets/ec8.pem" to pemBytes("PRIVATE KEY", ec.private.encoded),
                "assets/dsa8.der" to dsa.private.encoded,
                "assets/dsa1.pem" to pemBytes("DSA PRIVATE KEY", openSslDsa),
                "assets/ed.pk8" to ed.private.encoded,
                "assets/rsa1.der" to pkcs1,
            ),
        )
        val byFile = run.all<PrivateKeyFound>().associateBy { it.loc.file }
        assertEquals(7, byFile.size)
        assertEquals(spkiSha(rsa), byFile.getValue("assets/rsa1.pem").derivedSpkiSha256)
        assertEquals(spkiSha(rsa), byFile.getValue("assets/rsa1.der").derivedSpkiSha256)
        assertEquals(spkiSha(ec), byFile.getValue("assets/ec1.pem").derivedSpkiSha256)
        assertEquals(spkiSha(ec), byFile.getValue("assets/ec8.pem").derivedSpkiSha256)
        assertEquals(spkiSha(dsa), byFile.getValue("assets/dsa8.der").derivedSpkiSha256)
        assertEquals(spkiSha(dsa), byFile.getValue("assets/dsa1.pem").derivedSpkiSha256)
        assertEquals(spkiSha(ed), byFile.getValue("assets/ed.pk8").derivedSpkiSha256)
        assertEquals(listOf("DSA", "DSA", "EC", "EC", "Ed25519", "RSA", "RSA"), byFile.values.map { it.keyType }.sorted())
        assertEquals(256, byFile.getValue("assets/ec1.pem").size)
        assertEquals(256, byFile.getValue("assets/ed.pk8").size)
        assertTrue(run.diagnostics.isEmpty(), run.diagnostics.toString())
        assertTrue(run.all<PublicKeyFound>().isEmpty())
    }

    @Test
    fun `a private key over the RSA limit gives no size and no derived hash`() {
        val small = FakeContext.DEFAULT_LIMITS.copy(maxRsaModulusBits = 1024)
        val kp = CertBuilder.rsa()
        val run = scanApk(mapOf("assets/k.pem" to pemBytes("PRIVATE KEY", kp.private.encoded)), FakeContext(limits = small))
        val f = run.all<PrivateKeyFound>().single()
        assertEquals("RSA", f.keyType)
        assertNull(f.size)
        assertNull(f.derivedSpkiSha256)
        assertEquals(Confidence.MEDIUM, f.confidence)
        assertEquals(listOf(MaterialScanner.KEY_UNSUPPORTED), run.codes())
    }

    @Test
    fun `EC private key with explicit parameters gets no arithmetic`() {
        val ec = CertBuilder.ec()
        val explicitParams = SubjectPublicKeyInfo.getInstance(CertBuilder.explicitEcSpki().encoded).algorithm
        val inner = PrivateKeyInfo.getInstance(ec.private.encoded).parsePrivateKey()
        val pkcs8 = PrivateKeyInfo(explicitParams, inner).encoded
        val run = scanApk(mapOf("assets/explicit.pk8" to pkcs8))
        val f = run.all<PrivateKeyFound>().single()
        assertEquals("EC", f.keyType)
        assertNull(f.derivedSpkiSha256)
        assertEquals(listOf(MaterialScanner.KEY_UNSUPPORTED), run.codes())
        assertTrue(explicitParams.algorithm == X9ObjectIdentifiers.id_ecPublicKey)
    }

    @Test
    fun `a private key of an algorithm that is not derived is still reported, by type only`() {
        val mlDsa = AlgorithmIdentifier(ASN1ObjectIdentifier("2.16.840.1.101.3.4.3.18"))
        val pkcs8 = PrivateKeyInfo(mlDsa, DEROctetString(ByteArray(32) { (it * 7).toByte() })).encoded
        // A raw seed (not DER) inside the OCTET STRING, as early ML-DSA encodings had.
        val raw = DERSequence(arrayOf(ASN1Integer(0), mlDsa, DEROctetString(ByteArray(32) { 0x7f }))).encoded
        val run = scanApk(mapOf("assets/pq.pem" to pemBytes("PRIVATE KEY", pkcs8), "assets/raw.pk8" to raw))
        val keys = run.all<PrivateKeyFound>()
        assertEquals(listOf("ML-DSA-65", "ML-DSA-65"), keys.map { it.keyType })
        keys.forEach {
            assertNull(it.derivedSpkiSha256)
            assertNull(it.size)
            assertEquals(Confidence.MEDIUM, it.confidence)
        }
        assertTrue(run.diagnostics.isEmpty())
    }

    @Test
    fun `a label that promises a private key but holds something else gives no key finding`() {
        val cert = CertBuilder.selfSigned(CertBuilder.rsa())
        val run = scanApk(mapOf("assets/wrong.pem" to pemBytes("PRIVATE KEY", cert)))
        assertTrue(run.all<PrivateKeyFound>().isEmpty())
        assertEquals(listOf(MaterialScanner.MALFORMED), run.codes())
    }

    @Test
    fun `secret snippets are redacted and only high-entropy secrets get a hash (A_15)`() {
        val low = SecretValues.fromBytes("1234567890123456".toByteArray())
        assertEquals(EntropyClass.LOW, low.secret.entropy)
        assertNull(low.sha256IfHighEntropy)
        assertEquals("<redacted: 128-bit secret, low-entropy>", Redaction.secret(low.secret))

        val random = Random(5).nextBytes(32).also { it[0] = 0 } // not printable
        val high = SecretValues.fromBytes(random)
        assertEquals(EntropyClass.HIGH, high.secret.entropy)
        assertEquals(Hashing.sha256Hex(random), high.sha256IfHighEntropy)
        assertEquals("<redacted: 256-bit secret, high-entropy>", Redaction.secret(high.secret))
        assertFalse(Redaction.secret(high.secret).contains(BigInteger(1, random).toString(16)))

        assertEquals("<redacted: encrypted private key>", Redaction.privateKey(PrivateKeys.ENCRYPTED, null))
        assertEquals("<redacted: EC 256-bit private key>", Redaction.privateKey("EC", 256))
    }
}
