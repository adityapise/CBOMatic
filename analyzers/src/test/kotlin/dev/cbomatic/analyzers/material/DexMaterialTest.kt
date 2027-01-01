package dev.cbomatic.analyzers.material

import dev.cbomatic.analyzers.dex.DexAnalyzer
import dev.cbomatic.analyzers.material.MaterialTestSupport.b64
import dev.cbomatic.analyzers.material.MaterialTestSupport.hex
import dev.cbomatic.analyzers.material.MaterialTestSupport.scanDex
import dev.cbomatic.analyzers.material.MaterialTestSupport.smaliBytes
import dev.cbomatic.api.CertificateFound
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.Hashing
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.PrivateKeyFound
import dev.cbomatic.api.PublicKeyFound
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.Usage
import dev.cbomatic.fixtures.CertBuilder
import dev.cbomatic.fixtures.android.DexBuilder
import dev.cbomatic.fixtures.android.FakeContext
import dev.cbomatic.fixtures.android.MapArtifactView
import java.security.interfaces.RSAPrivateCrtKey
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DexMaterialTest {
    private val ec = CertBuilder.ec()
    private val spki = b64(ec.public.encoded)
    private val method = "Lcom/bank/T;->m()V"

    private fun material(findings: List<RawFinding>) = findings.filter { it.analyzer == MaterialAnalyzer.ID }

    @Test
    fun `base64 SPKI split over two constants joined by StringBuilder and decoded into X509EncodedKeySpec is found, HIGH`() {
        val half = spki.length / 2
        assertTrue(half < MaterialScanner.MIN_ENCODED_CHARS, "each part alone is below the 64-character threshold")
        val run = scanDex(
            DexBuilder.cls(
                "Lcom/bank/T;", registers = 8,
                body = """
                new-instance v0, Ljava/lang/StringBuilder;
                invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
                const-string v1, "${spki.substring(0, half)}"
                invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
                const-string v1, "${spki.substring(half)}"
                invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
                invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
                move-result-object v1
                const/4 v2, 0x0
                invoke-static {v1, v2}, Landroid/util/Base64;->decode(Ljava/lang/String;I)[B
                move-result-object v3
                new-instance v4, Ljava/security/spec/X509EncodedKeySpec;
                invoke-direct {v4, v3}, Ljava/security/spec/X509EncodedKeySpec;-><init>([B)V
                return-void
                """,
            ),
        )
        val key = material(run.findings).filterIsInstance<PublicKeyFound>().single()
        assertEquals(spki, key.spkiBase64)
        assertEquals(Confidence.HIGH, key.confidence)
        assertEquals(Usage.CONFIG, key.usage)
        assertEquals(method, key.loc.symbol)
        assertEquals("classes.dex", key.loc.file)
        assertEquals(OwnerHint.CodePackage("com.bank.T"), key.componentHint)
        assertTrue(run.diagnostics.isEmpty(), run.codes().toString())
    }

    @Test
    fun `the same joined string passed to a plain call is found with MEDIUM`() {
        val run = scanDex(
            DexBuilder.cls(
                "Lcom/bank/T;", registers = 8,
                body = """
                const-string v0, "${spki.substring(0, 40)}"
                const-string v1, "${spki.substring(40)}"
                invoke-virtual {v0, v1}, Ljava/lang/String;->concat(Ljava/lang/String;)Ljava/lang/String;
                move-result-object v0
                const/4 v2, 0x0
                invoke-static {v0, v2}, Landroid/util/Base64;->decode(Ljava/lang/String;I)[B
                return-void
                """,
            ),
        )
        val key = material(run.findings).filterIsInstance<PublicKeyFound>().single()
        assertEquals(spki, key.spkiBase64)
        assertEquals(Confidence.MEDIUM, key.confidence)
    }

    @Test
    fun `a single const-string with a base64 SPKI and no sink is MEDIUM at the const-string`() {
        val run = scanDex(DexBuilder.cls("Lcom/bank/T;", body = "const-string v0, \"$spki\"\nreturn-void"))
        val key = material(run.findings).filterIsInstance<PublicKeyFound>().single()
        assertEquals(Confidence.MEDIUM, key.confidence)
        assertEquals(method, key.loc.symbol)
        assertEquals(0L, key.loc.offset)
    }

    @Test
    fun `a hex certificate and a PEM certificate in a static field are parsed certificates`() {
        val cert = CertBuilder.selfSigned(ec, "CN=Dex Hex")
        val other = CertBuilder.selfSigned(CertBuilder.ec(), "CN=Dex Pem")
        val pem = MaterialTestSupport.pem("CERTIFICATE", other).replace("\n", "\\n")
        val run = scanDex(
            DexBuilder.cls("Lcom/bank/T;", body = "const-string v0, \"${hex(cert)}\"\nreturn-void"),
            """
            .class public Lcom/bank/K;
            .super Ljava/lang/Object;
            .field public static final PEM:Ljava/lang/String; = "$pem"
            """,
        )
        val certs = material(run.findings).filterIsInstance<CertificateFound>().sortedBy { it.details?.subject }
        assertEquals(listOf("CN=Dex Hex", "CN=Dex Pem"), certs.map { it.details?.subject })
        assertEquals("Lcom/bank/K;->PEM:Ljava/lang/String;", certs[1].loc.symbol)
        assertEquals(OwnerHint.CodePackage("com.bank.K"), certs[1].componentHint)
        assertTrue(certs.all { it.confidence == Confidence.MEDIUM })
    }

    @Test
    fun `a DER SPKI byte array is HIGH and a random 16-byte array not used as a key gives nothing`() {
        val der = ec.public.encoded
        val run = scanDex(
            DexBuilder.cls(
                "Lcom/bank/T;", registers = 4,
                body = """
                const/16 v0, ${der.size}
                new-array v0, v0, [B
                fill-array-data v0, :spki
                const/16 v1, 16
                new-array v1, v1, [B
                fill-array-data v1, :rnd
                return-void
                :spki
                .array-data 1
                    ${smaliBytes(der)}
                .end array-data
                :rnd
                .array-data 1
                    ${smaliBytes(RANDOM_16)}
                .end array-data
                """,
            ),
        )
        val found = material(run.findings)
        assertEquals(1, found.size, found.toString())
        val key = found.single() as PublicKeyFound
        assertEquals(b64(der), key.spkiBase64)
        assertEquals(Confidence.HIGH, key.confidence)
        assertEquals(method, key.loc.symbol)
    }

    @Test
    fun `strings that are not DER and long identifiers give no finding and no diagnostic`() {
        val noise = "A".repeat(80)
        val path = "com/example/very/long/package/name/that/looks/like/base64/AndKeepsGoingForAWhile"
        val run = scanDex(DexBuilder.cls("Lcom/bank/T;", body = "const-string v0, \"$noise\"\nconst-string v1, \"$path\"\nreturn-void"))
        assertTrue(material(run.findings).isEmpty())
        assertTrue(run.diagnostics.isEmpty())
    }

    @Test
    fun `leak canary - a base64 PKCS8 private key in DEX gives only type, size and the derived public key hash`() {
        val kp = CertBuilder.rsa()
        val body = b64(kp.private.encoded)
        val run = scanDex(DexBuilder.cls("Lcom/bank/T;", body = "const-string v0, \"$body\"\nreturn-void"))
        val f = material(run.findings).filterIsInstance<PrivateKeyFound>().single()
        assertEquals("RSA", f.keyType)
        assertEquals(2048, f.size)
        assertEquals(Hashing.sha256Hex(kp.public.encoded), f.derivedSpkiSha256)
        assertEquals(Confidence.MEDIUM, f.confidence)
        val out = run.serialised()
        val d = (kp.private as RSAPrivateCrtKey).privateExponent
        listOf(body, body.substring(0, 64), hex(kp.private.encoded).substring(0, 64), d.toString(16), Hashing.sha256Hex(kp.private.encoded))
            .forEach { assertFalse(out.contains(it), "private material in output") }
    }

    @Test
    fun `off-chain DEX material is CAPABILITY, and the file analyzer leaves dex files alone`() {
        val files = mapOf(
            "classes.dex" to DexBuilder.dex(DexBuilder.cls("Lcom/bank/A;")),
            "assets/x.dex" to DexBuilder.dex(DexBuilder.cls("Lcom/bank/T;", body = "const-string v0, \"$spki\"\nreturn-void")),
        )
        assertTrue(MaterialTestSupport.scanApk(files).findings.none { it is PublicKeyFound })
        val results = FakeContext().run(DexAnalyzer(), MapArtifactView(InputKind.APK, mapOf("" to files)))
        val key = results.flatMap { it.findings }.filterIsInstance<PublicKeyFound>().single()
        assertEquals(Usage.CAPABILITY, key.usage)
        assertEquals("assets/x.dex", key.loc.file)
    }

    private companion object {
        val RANDOM_16 = byteArrayOf(-61, 17, -98, 44, 7, -120, 91, -3, 66, -77, 28, 103, -45, 9, -14, 120)
    }
}
