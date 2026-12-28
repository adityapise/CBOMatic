package dev.cbomatic.cli

import dev.cbomatic.fixtures.android.DexBuilder
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir

/** C17: where the code sets more than one key size, the reader of the report and of the bank file sees the values. */
class UncertainKeySizeTest {
    @TempDir
    lateinit var dir: Path

    private val places = mapOf("Keys" to (2048 to 1024), "More" to (1024 to 4096), "Small" to (1024 to 512))

    private val dex = DexBuilder.dex(*places.map { (name, sizes) -> keys(name, sizes.first, sizes.second) }.toTypedArray())

    private fun keys(name: String, first: Int, second: Int) =
        DexBuilder.cls(
            "Lcom/example/bank/$name;",
            """
            const-string v0, "RSA"
            invoke-static {v0}, Ljava/security/KeyPairGenerator;->getInstance(Ljava/lang/String;)Ljava/security/KeyPairGenerator;
            move-result-object v0
            const/16 v1, $first
            invoke-virtual {v0, v1}, Ljava/security/KeyPairGenerator;->initialize(I)V
            if-eqz v2, :end
            const/16 v1, $second
            invoke-virtual {v0, v1}, Ljava/security/KeyPairGenerator;->initialize(I)V
            :end
            return-void
            """,
        )

    @Test
    fun `both sizes of every place are named in the report and in the bank file`() {
        val scan = HostileScan(dir, "tester")
        val (code, rec) = scan.run(BaseApp.apk().add("classes2.dex", dex).build(), "app.apk", emptyList(), HostileScan.LISTING)
        assertEquals(0, code, rec.errText)
        val notes = places.map { (name, sizes) ->
            val list = sizes.toList().sorted().joinToString(", ")
            val weak = if (name == "Small") ", but all are below 2048 bits, so the list shows 1024" else ""
            "more than one RSA key size ($list); the scan cannot tell which one is used$weak. Check this place: com.example.bank.$name.m"
        }
        for (file in listOf("internal/report.md", "submission/submission.html")) {
            // Without the writers' escapes: `\(` in Markdown, `&#40;` in HTML.
            val text = Regex("&#(\\d+);").replace(scan.text(file).replace("\\", "")) { it.groupValues[1].toInt().toChar().toString() }
            assertTrue("RSA-SIZE-MAY-BE-WEAK" in text && "KEY-SIZE-NOT-CERTAIN" in text && notes.all { it in text }, "$file: $text")
        }
    }
}
