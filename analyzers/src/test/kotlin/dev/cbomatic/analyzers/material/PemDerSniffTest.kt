package dev.cbomatic.analyzers.material

import dev.cbomatic.analyzers.material.MaterialTestSupport.pem
import dev.cbomatic.analyzers.material.MaterialTestSupport.pemBytes
import dev.cbomatic.analyzers.material.MaterialTestSupport.scanApk
import dev.cbomatic.api.AlgFlag
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.CertRole
import dev.cbomatic.api.CertificateFound
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.Hashing
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.KeyKind
import dev.cbomatic.api.PrivateKeyFound
import dev.cbomatic.api.PublicKeyFound
import dev.cbomatic.api.Usage
import dev.cbomatic.fixtures.CertBuilder
import dev.cbomatic.fixtures.android.FakeContext
import dev.cbomatic.fixtures.android.MapArtifactView
import java.security.interfaces.RSAPublicKey as JcaRsaPublicKey
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.pkcs.RSAPublicKey
import org.bouncycastle.asn1.x509.AlgorithmIdentifier

class PemDerSniffTest {
    private val kp = CertBuilder.rsa()
    private val cert = CertBuilder.selfSigned(kp)

    @Test
    fun `PEM certificate in assets gives the certificate, its public key and its signature algorithm`() {
        val run = scanApk(mapOf("assets/server.pem" to pemBytes("CERTIFICATE", cert)))
        val c = run.all<CertificateFound>().single()
        assertEquals(Base64.getEncoder().encodeToString(cert), c.derBase64)
        assertEquals(CertRole.EMBEDDED, c.role)
        assertEquals("pem", c.fileExtension)
        assertEquals(Confidence.HIGH, c.confidence)
        assertEquals(Usage.CONFIG, c.usage)
        assertEquals("assets/server.pem", c.loc.file)
        assertEquals(null, c.componentHint)
        assertEquals(Hashing.sha256Hex(cert), c.details?.sha256)
        val key = run.all<PublicKeyFound>().single()
        assertEquals(KeyKind.EMBEDDED, key.keyKind)
        assertEquals(Base64.getEncoder().encodeToString(kp.public.encoded), key.spkiBase64)
        val alg = run.all<AlgorithmUse>().single()
        assertEquals(ArgValue.Const("SHA256withRSA"), alg.rawAlgorithm)
        assertEquals(MaterialScanner.SINK_CERT, alg.sinkApi)
        assertEquals(listOf(AlgFlag.SIGNATURE_CONTEXT, AlgFlag.SELF_SIGNATURE), alg.flags)
        assertEquals(ArgValue.Const("2048"), alg.params["keySize"])
        assertTrue(run.diagnostics.isEmpty())
    }

    @Test
    fun `DER certificate in res-raw and concatenated DER certificates`() {
        val other = CertBuilder.selfSigned(CertBuilder.ec(), subject = "CN=Second")
        val run = scanApk(mapOf("res/raw/ca.der" to cert, "res/raw/chain.crt" to cert + other))
        val certs = run.all<CertificateFound>()
        assertEquals(3, certs.size)
        assertEquals(listOf("crt", "crt", "der"), certs.map { it.fileExtension }.sortedBy { it })
        assertEquals(listOf(0L, cert.size.toLong()), certs.filter { it.loc.file == "res/raw/chain.crt" }.map { it.loc.offset })
        assertTrue(run.diagnostics.isEmpty())
    }

    @Test
    fun `several PEM blocks of mixed kinds in one file`() {
        val ec = CertBuilder.ec()
        val text = "junk before\n" + pem("CERTIFICATE", cert) + "comment\n" + pem("PUBLIC KEY", ec.public.encoded) + pem("X509 CRL", byteArrayOf(0x30, 0))
        val run = scanApk(mapOf("assets/bundle.txt" to text.toByteArray()))
        assertEquals(1, run.all<CertificateFound>().size)
        assertEquals(
            listOf(kp.public.encoded, ec.public.encoded).map { Base64.getEncoder().encodeToString(it) }.sorted(),
            run.all<PublicKeyFound>().map { it.spkiBase64 }.sorted(),
        )
        assertEquals(listOf("PEM CERTIFICATE #1", "PEM PUBLIC KEY #2"), run.all<PublicKeyFound>().map { it.loc.symbol }.sortedBy { it })
    }

    @Test
    fun `PKCS1 RSA public key is wrapped into a SubjectPublicKeyInfo`() {
        val pub = kp.public as JcaRsaPublicKey
        val pkcs1 = RSAPublicKey(pub.modulus, pub.publicExponent).encoded
        val run = scanApk(mapOf("assets/rsa.pem" to pemBytes("RSA PUBLIC KEY", pkcs1), "assets/rsa.bin" to pkcs1))
        val keys = run.all<PublicKeyFound>()
        assertEquals(2, keys.size)
        keys.forEach { assertEquals(Base64.getEncoder().encodeToString(kp.public.encoded), it.spkiBase64) }
    }

    @Test
    fun `PEM pasted into JSON with escaped line breaks is found`() {
        val escaped = pem("CERTIFICATE", cert).replace("\n", "\\n").replace("/", "\\/")
        val run = scanApk(mapOf("assets/config.json" to "{\"cert\":\"$escaped\"}".toByteArray()))
        assertEquals(1, run.all<CertificateFound>().size)
    }

    @Test
    fun `encrypted private keys are reported without contents`() {
        val legacy = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\nAAAA\n-----END RSA PRIVATE KEY-----\n"
        val enc = EncryptedPrivateKeyInfo(AlgorithmIdentifier(PKCSObjectIdentifiers.id_PBES2), ByteArray(48) { it.toByte() }).encoded
        val run = scanApk(mapOf("assets/a.pem" to legacy.toByteArray(), "assets/b.pem" to pemBytes("ENCRYPTED PRIVATE KEY", enc), "assets/c.p8" to enc))
        val keys = run.all<PrivateKeyFound>().sortedBy { it.loc.file }
        assertEquals(listOf("RSA", PrivateKeys.ENCRYPTED, PrivateKeys.ENCRYPTED), keys.map { it.keyType })
        keys.forEach {
            assertEquals(null, it.derivedSpkiSha256)
            assertEquals(Confidence.MEDIUM, it.confidence)
            assertTrue(it.loc.symbol.orEmpty().contains("contents not readable"))
        }
    }

    @Test
    fun `text and binary files that only look like DER give nothing`() {
        val run = scanApk(
            mapOf(
                "assets/numbers.txt" to "0123456789 plain text".toByteArray(),
                "assets/zero.bin" to byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x05), // a valid SEQUENCE { INTEGER 5 }: no material shape
                "assets/empty.pem" to "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n".toByteArray(),
            ),
        )
        assertTrue(run.findings.isEmpty())
        assertEquals(listOf(MaterialScanner.PEM_MALFORMED), run.codes())
    }

    @Test
    fun `files the Files row covers, in every container`() {
        fun e(container: String, path: String) = EntryRef(container, path, 1, 1, 0, 0)
        // res/Eu.der: AGP resource shortening renamed res/raw/pub.der (FIX04, zoo case 052 in the R8 build).
        val yes = listOf(e("", "assets/a.pem"), e("", "res/raw/ca.der"), e("", "res/Eu.der"), e("", "root.crt"), e("", "okhttp3/internal/ca.pem"), e("", "META-INF/certs/x.pem"))
        val no = listOf(
            e("", "classes.dex"), e("", "lib/arm64-v8a/libx.so"), e("", "res/drawable/x.png"), e("", "res/8G.xml"), e("", "AndroidManifest.xml"),
            e("", "resources.arsc"), e("", "META-INF/CERT.RSA"), e("", "META-INF/CERT.SF"), e("", "META-INF/MANIFEST.MF"), e("", "assets/"),
        )
        yes.forEach { assertTrue(MaterialAnalyzer.isMaterialFile(InputKind.APK, it), it.path) }
        no.forEach { assertFalse(MaterialAnalyzer.isMaterialFile(InputKind.APK, it), it.path) }
        val aabYes = listOf(e("base/", "assets/a.pem"), e("base/", "root/b.crt"), e("feature/", "res/raw/c.der"))
        val aabNo = listOf(e("base/", "dex/classes.dex"), e("base/", "manifest/AndroidManifest.xml"), e("base/", "resources.pb"), e("", "BundleConfig.pb"), e("base/", "res/xml/nsc.xml"))
        aabYes.forEach { assertTrue(MaterialAnalyzer.isMaterialFile(InputKind.AAB, it), it.path) }
        aabNo.forEach { assertFalse(MaterialAnalyzer.isMaterialFile(InputKind.AAB, it), it.path) }
        assertFalse(MaterialAnalyzer.isMaterialFile(InputKind.APKS, e("", "toc.pb")))
        assertTrue(MaterialAnalyzer.isMaterialFile(InputKind.APKS, e("splits/base-master.apk", "assets/a.pem")))
    }

    @Test
    fun `split APKs of an apks set are scanned as nested containers`() {
        val view = MapArtifactView(
            InputKind.APKS,
            mapOf("" to mapOf("toc.pb" to byteArrayOf(1)), "splits/base-master.apk" to mapOf("assets/ca.pem" to pemBytes("CERTIFICATE", cert))),
        )
        val run = MaterialTestSupport.run(view)
        assertEquals("splits/base-master.apk!/assets/ca.pem", run.all<CertificateFound>().single().loc.file)
    }

    @Test
    fun `a file above the material byte budget is truncated with an INFO signal`() {
        val big = pemBytes("CERTIFICATE", cert) + ByteArray(4096)
        val run = scanApk(mapOf("assets/big.pem" to big), FakeContext(materialBytesPerEntry = 2048))
        val s = run.signals.single()
        assertEquals("MATERIAL-TRUNCATED", s.code)
        assertEquals(null, s.affects)
        assertEquals(listOf("assets/big.pem"), s.entries)
    }
}
