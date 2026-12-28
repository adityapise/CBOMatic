package dev.cbomatic.analyzers.material

import dev.cbomatic.analyzers.material.MaterialTestSupport.b64
import dev.cbomatic.analyzers.material.MaterialTestSupport.hex
import dev.cbomatic.analyzers.material.MaterialTestSupport.pemBytes
import dev.cbomatic.analyzers.material.MaterialTestSupport.scanApk
import dev.cbomatic.analyzers.material.MaterialTestSupport.scanNative
import dev.cbomatic.api.PublicKeyFound
import dev.cbomatic.fixtures.ElfBuilder
import java.security.KeyPairGenerator
import java.util.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.bouncycastle.jce.provider.BouncyCastleProvider

/**
 * C11: OpenSSL carries the six 22-byte ML-DSA and ML-KEM SubjectPublicKeyInfo headers next to each other, with no key
 * behind them. The DER length of the first one reaches over the others, so a header alone must never count as a key.
 */
class PqcKeyHeadersTest {
    /** SEQUENCE { SEQUENCE { OID }, BIT STRING } up to the BIT STRING's unused-bits byte (RFC 9881, RFC 9935). */
    private val headers: List<ByteArray> = listOf(
        "30820532300b06096086480165030403110382052100",
        "308207b2300b0609608648016503040312038207a100",
        "30820a32300b060960864801650304031303820a2100",
        "30820332300b06096086480165030404010382032100",
        "308204b2300b0609608648016503040402038204a100",
        "30820632300b06096086480165030404030382062100",
    ).map { bytes(it) }

    private fun bytes(h: String): ByteArray = h.replace(" ", "").chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private val table: ByteArray = headers.fold(ByteArray(0)) { all, h -> all + h }
    private val noise = ByteArray(4096).also { Random(11).nextBytes(it) }

    private fun lib(data: ByteArray): ByteArray =
        ElfBuilder().segment(ElfBuilder.PT_LOAD, ElfBuilder.PF_R or ElfBuilder.PF_X, data).build()

    private fun nativeKeys(data: ByteArray): List<String> =
        scanNative(mapOf("lib/arm64-v8a/libcrypto.so" to lib(data))).all<PublicKeyFound>().map { it.spkiBase64 }

    private fun real(name: String): ByteArray = KeyPairGenerator.getInstance(name, BouncyCastleProvider()).generateKeyPair().public.encoded

    private val names = listOf("ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")

    @Test
    fun `the header table alone, at the end of a file and before random bytes gives no key`() {
        assertEquals(emptyList(), nativeKeys(table))
        assertEquals(emptyList(), nativeKeys(noise + table))
        assertEquals(emptyList(), nativeKeys(table + noise))
        assertEquals(emptyList(), nativeKeys(table + ByteArray(4096)))
    }

    @Test
    fun `a table with zero bytes between the headers gives no key`() {
        for (gap in listOf(2, 10)) {
            val padded = headers.fold(ByteArray(0)) { all, h -> all + h + ByteArray(gap) }
            assertEquals(emptyList(), nativeKeys(padded + noise), "$gap")
            assertEquals(emptyList(), nativeKeys(noise + padded + noise), "$gap")
        }
    }

    @Test
    fun `the table as a whole file, a hex string or a PEM block gives no key`() {
        val first = (table + noise).copyOf(headers[0].size + 1312)
        val files = mapOf("assets/a.der" to first, "assets/a.pem" to pemBytes("PUBLIC KEY", first), "assets/a.txt" to hex(first).toByteArray())
        // The analyzer wipes the bytes it was given, so each run gets its own copy.
        assertEquals(emptyList(), scanApk(files.mapValues { it.value.copyOf() }).all<PublicKeyFound>())
        for ((name, file) in files.filterKeys { it != "assets/a.txt" }) {
            assertTrue(scanApk(mapOf(name to file)).codes() == listOf(MaterialScanner.MALFORMED), name)
        }
        assertEquals(emptyList(), nativeKeys(noise + b64(first).toByteArray() + ByteArray(8)))
    }

    @Test
    fun `real keys stay, also directly behind each other`() {
        for (name in names) {
            val a = real(name)
            val b = real(name)
            assertEquals(listOf(b64(a)), nativeKeys(noise + a + noise), name)
            assertEquals(listOf(b64(a), b64(b)), nativeKeys(a + b), name)
        }
    }

    @Test
    fun `a real key at the end of a file and behind a table stays`() {
        val key = real("ML-KEM-1024")
        assertEquals(listOf(b64(key)), nativeKeys(noise + key))
        assertEquals(listOf(b64(key)), nativeKeys(table + noise + key))
    }

    @Test
    fun `31 zero bytes in a key are kept, 32 are not a key`() {
        val key = real("ML-DSA-65")
        fun zeroed(n: Int) = key.copyOf().also { it.fill(0, 500, 500 + n); it[499] = 1; it[500 + n] = 1 }
        assertEquals(listOf(b64(zeroed(31))), nativeKeys(zeroed(31)))
        assertEquals(emptyList(), nativeKeys(zeroed(32)))
    }
}
