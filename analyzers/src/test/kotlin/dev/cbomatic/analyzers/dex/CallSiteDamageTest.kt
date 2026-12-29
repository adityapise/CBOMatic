package dev.cbomatic.analyzers.dex

import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.fixtures.android.DexBuilder
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.test.Test
import kotlin.test.assertEquals

/** A call site that cannot be read is reported: the file is partial, and the other findings stay. */
class CallSiteDamageTest {
    private val head = "Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;"

    private val lambda = "invoke-custom {}, call_site_0(\"run\", ()Ljava/lang/Runnable;, ()V, " +
        "invoke-static@Lcom/bank/T;->m()V, ()V)@Ljava/lang/invoke/LambdaMetafactory;->metafactory(" +
        "${head}Ljava/lang/invoke/MethodType;Ljava/lang/invoke/MethodHandle;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/CallSite;"

    private val concat = "invoke-custom {v0}, call_site_0(\"makeConcatWithConstants\", (Ljava/lang/String;)Ljava/lang/String;, " +
        "\"\\u0002\\u0001\", \"AES/\")@Ljava/lang/invoke/StringConcatFactory;->makeConcatWithConstants(" +
        "${head}Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/invoke/CallSite;"

    private fun dex(call: String) = DexBuilder.dex(
        DexBuilder.cls(
            "Lcom/bank/T;",
            body = """
                const-string v0, "MD5"
                invoke-static {v0}, Ljava/security/MessageDigest;->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;
                $call
                return-void
            """.trimIndent(),
        ),
    )

    /** [bytes] with the index of the call site's last item of [type] set to one the file does not have. */
    private fun damaged(bytes: ByteArray, type: Int): ByteArray {
        val le = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val map = le.getInt(0x34)
        val entry = (0 until le.getInt(map)).map { map + 4 + it * 12 }.first { le.getShort(it).toInt() == 0x0007 } // call_site_id_item
        var at = le.getInt(le.getInt(entry + 8))
        var found = -1
        repeat(bytes[at++].toInt()) {
            val header = bytes[at].toInt() and 0xff
            if (header and 0x1f == type) found = at + 1
            at += 1 + if (header and 0x1f >= 0x1e) 0 else (header ushr 5) + 1
        }
        return bytes.copyOf().also { it[found] = 0x7f }
    }

    private fun assertReported(bytes: ByteArray) {
        val run = DexTestSupport.runAll(DexTestSupport.apk(mapOf("classes.dex" to bytes))).getValue("classes.dex")
        val diagnostic = run.result.diagnostics.single()
        assertEquals(DexAnalyzer.CALL_SITE_DAMAGED to DiagnosticStatus.FAILED, diagnostic.code to diagnostic.status)
        val signal = run.result.coverageSignals.single { it.code == DexAnalyzer.ANOMALOUS }
        assertEquals(DexAnalyzer.CALL_SITE_DAMAGED to CoverageLevel.REDUCED, signal.detail to signal.affects)
        assertEquals(1, run.result.findings.filterIsInstance<AlgorithmUse>().size)
    }

    private fun assertClean(bytes: ByteArray) {
        val run = DexTestSupport.runAll(DexTestSupport.apk(mapOf("classes.dex" to bytes))).getValue("classes.dex")
        assertEquals(emptyList(), run.result.diagnostics)
    }

    @Test
    fun `a damaged lambda site is reported`() {
        val bytes = dex(lambda)
        assertClean(bytes)
        assertReported(damaged(bytes, 0x16)) // the implementation method handle
    }

    /** Only the tracker reads the constant, and it gives "unknown" for damage without a word. */
    @Test
    fun `a damaged string join site is reported`() {
        val bytes = dex(concat)
        assertClean(bytes)
        assertReported(damaged(bytes, 0x17)) // the constant after the recipe
    }
}
