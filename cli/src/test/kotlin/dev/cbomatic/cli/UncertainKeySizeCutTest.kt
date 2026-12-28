package dev.cbomatic.cli

import dev.cbomatic.fixtures.ZipBuilder
import dev.cbomatic.fixtures.android.DexBuilder
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir

/** C17: an RSA size below 2048 that no asset shows is in the bank files, however many other notes and signals there are. */
class UncertainKeySizeCutTest {
    @TempDir
    lateinit var dir: Path

    private fun two(api: String, alg: String, call: String, name: String, first: Int, second: Int) = DexBuilder.cls(
        "Lcom/example/bank/$name;",
        """
        const-string v0, "$alg"
        invoke-static {v0}, $api->getInstance(Ljava/lang/String;)$api
        move-result-object v0
        const/16 v1, $first
        invoke-virtual {v0, v1}, $api->$call(I)V
        if-eqz v2, :end
        const/16 v1, $second
        invoke-virtual {v0, v1}, $api->$call(I)V
        :end
        return-void
        """,
    )

    private fun aes(i: Int, second: Int) = two("Ljavax/crypto/KeyGenerator;", "AES", "init", "A$i", 128, second)

    private val rsa = two("Ljava/security/KeyPairGenerator;", "RSA", "initialize", "Weak", 2048, 1024)

    private fun assertRsaShown(apk: ZipBuilder) {
        val scan = HostileScan(dir, "tester")
        val (code, rec) = scan.run(apk.build(), "app.apk", listOf("--fail-on-coverage", "none"), HostileScan.LISTING)
        assertEquals(0, code, rec.errText)
        val note = "more than one RSA key size (1024, 2048)"
        for (file in listOf("internal/report.md", "submission/submission.html", "submission/cbom.cdx.json")) {
            val text = Regex("&#(\\d+);").replace(scan.text(file).replace("\\", "")) { it.groupValues[1].toInt().toChar().toString() }
            assertTrue("RSA-SIZE-MAY-BE-WEAK" in text && note in text && "com.example.bank.Weak.m" in text, "$file: $text")
        }
    }

    @Test
    fun `ten AES notes do not push the RSA sizes out`() {
        val dex = DexBuilder.dex(*(List(10) { aes(it, 130 + it) } + rsa).toTypedArray())
        assertRsaShown(BaseApp.apk().add("classes2.dex", dex))
    }

    @Test
    fun `ten signals that lower coverage do not push the RSA sizes out`() {
        val apk = BaseApp.apk().add("classes2.dex", DexBuilder.dex(rsa))
        for (i in 3..12) {
            apk.add("classes$i.dex", DexBuilder.dex(DexBuilder.cls("Lcom/example/bank/B$i;"))) {
                localCrc = 1
                cdCrc = 1
            }
        }
        assertRsaShown(apk)
    }

    @Test
    fun `more AES notes than one file may give do not drop the RSA sizes`() {
        val dex = DexBuilder.dex(*(List(21) { aes(it, 130 + it) } + rsa).toTypedArray())
        assertRsaShown(BaseApp.apk().add("classes2.dex", dex))
    }
}
