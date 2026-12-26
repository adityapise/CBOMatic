package dev.cbomatic.analyzers.material

import dev.cbomatic.analyzers.material.MaterialTestSupport.b64
import dev.cbomatic.analyzers.material.MaterialTestSupport.hex
import dev.cbomatic.analyzers.material.MaterialTestSupport.scanDex
import dev.cbomatic.analyzers.material.MaterialTestSupport.smaliBytes
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.EntropyClass
import dev.cbomatic.api.Hashing
import dev.cbomatic.api.SecretKeyFound
import dev.cbomatic.fixtures.android.DexBuilder
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** §5.5 "DEX byte arrays": a 16/24/32-byte constant is a key only when it flows into `SecretKeySpec` (FIND-HARDCODED-KEY). */
class ByteArrayKeyTest {
    private fun keyClass(bytes: ByteArray, extra: String = "") = DexBuilder.cls(
        "Lcom/bank/T;", registers = 6,
        body = """
        const/16 v0, ${bytes.size}
        new-array v1, v0, [B
        fill-array-data v1, :key
        const-string v3, "AES"
        new-instance v2, Ljavax/crypto/spec/SecretKeySpec;
        invoke-direct {v2, v1, v3}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V
        $extra
        return-void
        :key
        .array-data 1
            ${smaliBytes(bytes)}
        .end array-data
        """,
    )

    @Test
    fun `a high-entropy byte 16 constant into SecretKeySpec is a hard-coded key with a fingerprint`() {
        val run = scanDex(keyClass(HIGH_16))
        val f = run.all<SecretKeyFound>().single()
        assertEquals(16, f.secret.length)
        assertEquals(EntropyClass.HIGH, f.secret.entropy)
        assertEquals(Confidence.HIGH, f.confidence)
        assertEquals("AES", f.algorithm)
        assertEquals(Hashing.sha256Hex(HIGH_16), assertNotNull(f.sha256IfHighEntropy))
        assertTrue(run.findings.none { it.analyzer == MaterialAnalyzer.ID }, "the key array is not reported as material")
    }

    @Test
    fun `24 and 32 byte constants are keys of their length`() {
        listOf(24, 32).forEach { n ->
            val key = ByteArray(n) { ((it * 37 + 11) xor (it shl 3)).toByte() }
            assertEquals(n, scanDex(keyClass(key)).all<SecretKeyFound>().single().secret.length)
        }
    }

    @Test
    fun `a getBytes key of 1234567890123456 is low-entropy with no hash`() {
        val run = scanDex(
            DexBuilder.cls(
                "Lcom/bank/T;", registers = 6,
                body = """
                const-string v0, "$CANARY"
                invoke-virtual {v0}, Ljava/lang/String;->getBytes()[B
                move-result-object v1
                const-string v3, "HmacSHA256"
                new-instance v2, Ljavax/crypto/spec/SecretKeySpec;
                invoke-direct {v2, v1, v3}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V
                return-void
                """,
            ),
        )
        val f = run.all<SecretKeyFound>().single()
        assertEquals(16, f.secret.length)
        assertTrue(f.secret.printable)
        assertEquals(EntropyClass.LOW, f.secret.entropy)
        assertNull(f.sha256IfHighEntropy)
    }

    @Test
    fun `a 16-byte array that never reaches SecretKeySpec gives nothing`() {
        val run = scanDex(
            DexBuilder.cls(
                "Lcom/bank/T;", registers = 4,
                body = """
                const/16 v0, 16
                new-array v1, v0, [B
                fill-array-data v1, :key
                return-void
                :key
                .array-data 1
                    ${smaliBytes(HIGH_16)}
                .end array-data
                """,
            ),
        )
        assertTrue(run.findings.isEmpty(), run.findings.toString())
    }

    @Test
    fun `leak canary - key bytes, base64 and SHA-256 of a low-entropy key never reach the serialised findings`() {
        val canary = CANARY.toByteArray(Charsets.US_ASCII)
        val run = scanDex(keyClass(canary), DexBuilder.cls("Lcom/bank/U;", body = "const-string v0, \"x\"\nreturn-void"))
        assertTrue(run.all<SecretKeyFound>().isNotEmpty())
        val out = run.serialised()
        listOf(CANARY, hex(canary), b64(canary), Hashing.sha256Hex(canary), smaliBytes(canary))
            .forEach { assertFalse(out.contains(it), "leaked $it") }
    }

    private companion object {
        const val CANARY = "1234567890123456"
        val HIGH_16 = byteArrayOf(-61, 17, -98, 44, 7, -120, 91, -3, 66, -77, 28, 103, -45, 9, -14, 120)
    }
}
