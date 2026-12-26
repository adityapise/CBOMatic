package dev.cbomatic.cli

import dev.cbomatic.fixtures.CertBuilder
import dev.cbomatic.fixtures.ElfBuilder
import dev.cbomatic.fixtures.android.DexBuilder
import java.nio.file.Files
import java.nio.file.Path
import java.security.interfaces.RSAPrivateCrtKey
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource

/**
 * §10 #6: a private key, a low-entropy AES key and a user name in the paths go in; none of them, in any encoding,
 * comes out in an output file, `scan.log`, stdout or stderr (`-v`). Checked for the normal run and for the parent
 * fallback, which writes the outputs from the spool.
 */
class LeakCanaryTest {
    @TempDir
    lateinit var dir: Path

    private val key = CertBuilder.rsa()
    private val pkcs8: ByteArray = key.private.encoded
    private val pem = CertBuilder.pem("PRIVATE KEY", pkcs8)

    private fun input(): ByteArray {
        val base64 = Base64.getEncoder().encodeToString(pkcs8)
        val dex = DexBuilder.dex(
            DexBuilder.cls("Lcom/example/bank/BankApp;", LOW_ENTROPY_KEY_SMALI),
            DexBuilder.cls("Lcom/example/bank/MainActivity;", "const-string v0, \"$base64\"\nreturn-void"),
            DexBuilder.cls("Lcom/example/bank/SettingsActivity;"),
            DexBuilder.cls("Lcom/example/sync/SyncService;"),
        )
        return BaseApp.apk().replace("classes.dex", dex)
            .add("assets/server.pem", pem.toByteArray())
            .add("res/raw/server.der", pkcs8)
            .add("assets/www/app.js", "var k = \"${pem.replace("\n", "\\n")}\";\n".toByteArray())
            .add("lib/arm64-v8a/libkeys.so", ElfBuilder().rodata("hello", pem).build())
            .build()
    }

    private fun needles(): Map<String, String> =
        LeakNeedles.privateKey("key", key.private as RSAPrivateCrtKey) + LeakNeedles.weakKey("weak key", WEAK_KEY.toByteArray()) +
            mapOf("user name" to USER, "sandbox folder" to dir.fileName.toString())

    @ParameterizedTest
    @ValueSource(booleans = [false, true])
    fun `no secret and no user name leaves the scan`(fallback: Boolean) {
        val scan = HostileScan(dir, USER)
        val (code, rec) = scan.run(input(), "app.apk", listOf("-v"), if (fallback) HostileScan.DYING else HostileScan.LISTING)
        assertEquals(if (fallback) 4 else 0, code, rec.errText)

        // The scan really met all three canaries.
        val findings = scan.text("internal/findings.csv")
        assertTrue("FIND-HARDCODED-KEY" in findings, findings)
        val places = CbomView(scan.out.resolve("submission/cbom.cdx.json")).locations("FIND-PRIVKEY-SHIPPED")
        for (file in listOf("assets/server.pem", "res/raw/server.der", "lib/arm64-v8a/libkeys.so", "assets/www/app.js", "classes.dex")) {
            assertTrue(places.any { file in it }, "$file is not reported: $places")
        }

        val texts = HostileScan.files(scan.out).associateWith { String(Files.readAllBytes(scan.out.resolve(it)), Charsets.ISO_8859_1) } +
            mapOf("stdout" to rec.out.toString(), "stderr" to rec.errText)
        assertTrue(OutputFolder.SCAN_LOG in texts && texts.size > 10, texts.keys.toString())
        assertEquals(emptyList(), LeakNeedles.find(needles(), texts))
    }

    @Test
    fun `the search finds a planted key`() {
        val found = LeakNeedles.find(needles(), mapOf("planted.txt" to pem + "key=$WEAK_KEY"))
        val lines = pem.lines().count { it.isNotEmpty() && !it.startsWith("-----") }
        assertEquals(List(lines) { "key PEM line $it in planted.txt" } + "PEM header in planted.txt" + "weak key raw in planted.txt", found)
    }

    private companion object {
        const val USER = "canary-user-priya"
        const val WEAK_KEY = "1234567890123456"
        const val LOW_ENTROPY_KEY_SMALI = """
            const-string v0, "$WEAK_KEY"
            invoke-virtual {v0}, Ljava/lang/String;->getBytes()[B
            move-result-object v0
            new-instance v1, Ljavax/crypto/spec/SecretKeySpec;
            const-string v2, "AES"
            invoke-direct {v1, v0, v2}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V
            return-void"""
    }
}
