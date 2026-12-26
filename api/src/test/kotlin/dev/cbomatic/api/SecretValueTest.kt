package dev.cbomatic.api

import java.security.SecureRandom
import java.util.Base64
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class SecretValueTest {
    private val canary = "1234567890123456".toByteArray(Charsets.US_ASCII)

    private fun forms(key: ByteArray): List<String> = listOf(
        String(key, Charsets.ISO_8859_1),
        key.joinToString("") { "%02x".format(it.toInt() and 0xff) },
        key.joinToString("") { "%02X".format(it.toInt() and 0xff) },
        Base64.getEncoder().encodeToString(key),
        Base64.getEncoder().withoutPadding().encodeToString(key),
        key.contentToString(),
    )

    /** Every way the model may print a secret: toString, JSON, hashCode text, props that hold it. */
    private fun outputs(v: SecretValue): List<String> {
        val props = SecretKeyProps("AES", v.secret, v.sha256IfHighEntropy, "javax.crypto.spec.SecretKeySpec.<init>", "APP")
        return listOf(
            v.toString(), v.secret.toString(), v.secret.hashCode().toString(), props.toString(),
            Json.encodeToString(ArgValue.serializer(), v.secret), Json.encodeToString(SecretKeyProps.serializer(), props),
        )
    }

    private fun assertNoKeyBytes(key: ByteArray, v: SecretValue) {
        for (out in outputs(v)) for (form in forms(key)) assertFalse(out.contains(form), "output leaks the key: $out")
    }

    @Test
    fun `canary key is low-entropy, gets no hash and never appears in output`() {
        val v = SecretValues.fromBytes(canary.copyOf())
        assertEquals(ArgValue.Secret(16, printable = true, entropy = EntropyClass.LOW), v.secret)
        assertNull(v.sha256IfHighEntropy)
        assertNoKeyBytes(canary, v)
    }

    @Test
    fun `random 32-byte key is high-entropy with a hash and never appears in output`() {
        val key = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val v = SecretValues.fromBytes(key.copyOf())
        assertEquals(EntropyClass.HIGH, v.secret.entropy)
        assertEquals(Hashing.sha256Hex(key), assertNotNull(v.sha256IfHighEntropy))
        assertNoKeyBytes(key, v)
    }

    @Test
    fun `periodic, sequential and too few distinct bytes are low-entropy`() {
        val periodic = ByteArray(16) { if (it % 2 == 0) 0x01 else 0x9f.toByte() }
        val sequential = ByteArray(16) { it.toByte() }
        val allEqual = ByteArray(16) { 0x05 }
        val thirteenDistinct = byteArrayOf(1, 2, 4, 8, 16, 3, 5, 9, 17, 6, 10, 18, 12, 1, 2, 4)
        for (b in listOf(periodic, sequential, allEqual, thirteenDistinct)) {
            val v = SecretValues.fromBytes(b)
            assertEquals(EntropyClass.LOW, v.secret.entropy, b.contentToString())
            assertNull(v.sha256IfHighEntropy)
        }
        assertTrue(SecretValues.periodic(periodic))
        assertTrue(SecretValues.sequential(sequential))
        assertEquals(104, SecretValues.estimatedBits(thirteenDistinct))
    }

    @Test
    fun `14 distinct non-printable bytes reach 112 bits and are high-entropy`() {
        val b = byteArrayOf(1, 2, 4, 8, 16, 3, 5, 9, 17, 6, 10, 18, 12, 0x90.toByte(), 1, 2)
        assertEquals(112, SecretValues.estimatedBits(b))
        assertEquals(EntropyClass.HIGH, SecretValues.fromBytes(b).secret.entropy)
    }

    @Test
    fun `char array passwords are always low-entropy and never hashed`() {
        val v = SecretValues.fromChars("S3cr3t!Passw0rd#".toCharArray())
        assertEquals(EntropyClass.LOW, v.secret.entropy)
        assertNull(v.sha256IfHighEntropy)
        assertFalse(v.toString().contains("S3cr3t"))
    }

    @Test
    fun `a low-entropy secret cannot carry a hash`() {
        val low = SecretValues.fromBytes(canary).secret
        kotlin.runCatching { SecretKeyProps("AES", low, "00", "sink", "APP") }.also { assertTrue(it.isFailure) }
    }
}
