package dev.cbomatic.engine.normalise

import dev.cbomatic.api.AlgorithmProps
import dev.cbomatic.api.Taxonomy
import dev.cbomatic.engine.normalise.Norm.CIPHER
import dev.cbomatic.engine.normalise.Norm.DIGEST
import dev.cbomatic.engine.normalise.Norm.KEY_AGREEMENT
import dev.cbomatic.engine.normalise.Norm.KPG
import dev.cbomatic.engine.normalise.Norm.MAC
import dev.cbomatic.engine.normalise.Norm.SIGNATURE
import dev.cbomatic.engine.normalise.Norm.SKF
import dev.cbomatic.engine.normalise.Norm.one
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/** A.14 value table: OID, classicalSecurityLevel, nistQuantumSecurityLevel and taxonomy, one test per row. */
class QuantumLevelTest {

    private fun check(p: AlgorithmProps, oid: String?, classical: Int?, quantum: Int?, taxonomy: Taxonomy, label: String = p.raw) {
        assertEquals(oid, p.oid, "$label oid")
        assertEquals(classical, p.classicalLevel, "$label classical")
        assertEquals(quantum, p.nistQLevel, "$label quantum")
        assertEquals(taxonomy, p.taxonomy, "$label taxonomy")
    }

    private fun aes(size: Int, mode: String) = one("AES_$size/$mode/NoPadding")

    @Test
    fun `AES-128 GCM CBC ECB CTR`() {
        check(aes(128, "GCM"), "2.16.840.1.101.3.4.1.6", 128, 1, Taxonomy.SYM)
        check(aes(128, "CBC"), "2.16.840.1.101.3.4.1.2", 128, 1, Taxonomy.SYM)
        check(aes(128, "ECB"), "2.16.840.1.101.3.4.1.1", 128, 1, Taxonomy.SYM)
        check(aes(128, "CTR"), null, 128, 1, Taxonomy.SYM)
    }

    @Test
    fun `AES-192`() {
        check(aes(192, "GCM"), "2.16.840.1.101.3.4.1.26", 192, 3, Taxonomy.SYM)
        check(aes(192, "CBC"), "2.16.840.1.101.3.4.1.22", 192, 3, Taxonomy.SYM)
    }

    @Test
    fun `AES-256`() {
        check(aes(256, "GCM"), "2.16.840.1.101.3.4.1.46", 256, 5, Taxonomy.SYM)
        check(aes(256, "CBC"), "2.16.840.1.101.3.4.1.42", 256, 5, Taxonomy.SYM)
    }

    @Test
    fun `AES without a known key size has no level`() {
        check(one("AES/GCM/NoPadding"), null, null, null, Taxonomy.SYM)
    }

    @Test
    fun `ChaCha20-Poly1305`() {
        check(one("ChaCha20/Poly1305/NoPadding"), "1.2.840.113549.1.9.16.3.18", 256, 5, Taxonomy.SYM)
    }

    @Test
    fun `DES-CBC, 3DES 3-key, 3DES 2-key`() {
        check(one("DES/CBC/PKCS5Padding"), "1.3.14.3.2.7", 56, 0, Taxonomy.SYM)
        check(one("DESede/CBC/PKCS5Padding", CIPHER, mapOf("keySize" to "168")), "1.2.840.113549.3.7", 112, 0, Taxonomy.SYM)
        check(one("DESede/CBC/PKCS5Padding", CIPHER, mapOf("keySize" to "112")), "1.2.840.113549.3.7", 80, 0, Taxonomy.SYM)
    }

    @Test
    fun `Blowfish`() {
        check(one("Blowfish/CBC/PKCS5Padding"), null, null, 0, Taxonomy.SYM)
    }

    @Test
    fun `SHA-1, SHA-256, SHA-384, SHA-512, SHA3-256`() {
        check(one("SHA-1", DIGEST), "1.3.14.3.2.26", 63, 0, Taxonomy.HASH)
        check(one("SHA-256", DIGEST), "2.16.840.1.101.3.4.2.1", 128, 2, Taxonomy.HASH)
        check(one("SHA-384", DIGEST), "2.16.840.1.101.3.4.2.2", 192, 4, Taxonomy.HASH)
        check(one("SHA-512", DIGEST), "2.16.840.1.101.3.4.2.3", 256, 5, Taxonomy.HASH)
        check(one("SHA3-256", DIGEST), "2.16.840.1.101.3.4.2.8", 128, 2, Taxonomy.HASH)
    }

    @Test
    fun `MD5`() {
        check(one("MD5", DIGEST), "1.2.840.113549.2.5", 0, 0, Taxonomy.HASH)
    }

    @Test
    fun `HMAC-SHA-1, -256, -384, -512`() {
        check(one("HmacSHA1", MAC), "1.2.840.113549.2.7", null, null, Taxonomy.MAC)
        check(one("HmacSHA256", MAC), "1.2.840.113549.2.9", null, null, Taxonomy.MAC)
        check(one("HmacSHA384", MAC), "1.2.840.113549.2.10", null, null, Taxonomy.MAC)
        check(one("HmacSHA512", MAC), "1.2.840.113549.2.11", null, null, Taxonomy.MAC)
    }

    @Test
    fun `PBKDF2`() {
        check(one("PBKDF2WithHmacSHA256", SKF), "1.2.840.113549.1.5.12", null, null, Taxonomy.KDF)
    }

    @Test
    fun `RSA-n OIDs per form`() {
        val k = mapOf("keySize" to "2048")
        check(one("RSA/ECB/PKCS1Padding", CIPHER, k), "1.2.840.113549.1.1.1", 112, 0, Taxonomy.RSA)
        check(one("RSA/ECB/OAEPPadding", CIPHER, k), "1.2.840.113549.1.1.7", 112, 0, Taxonomy.RSA)
        check(one("SHA256withRSA/PSS", SIGNATURE, k), "1.2.840.113549.1.1.10", 112, 0, Taxonomy.RSA)
        check(one("SHA256withRSA", SIGNATURE, k), "1.2.840.113549.1.1.11", 112, 0, Taxonomy.RSA)
        check(one("SHA1withRSA", SIGNATURE, k), "1.2.840.113549.1.1.5", 112, 0, Taxonomy.RSA)
        check(one("SHA384withRSA", SIGNATURE, k), "1.2.840.113549.1.1.12", 112, 0, Taxonomy.RSA)
        check(one("SHA512withRSA", SIGNATURE, k), "1.2.840.113549.1.1.13", 112, 0, Taxonomy.RSA)
    }

    @Test
    fun `RSA-n classical level by size, floored to SP 800-57`() {
        val expected = mapOf(1024 to 80, 1536 to 80, 2048 to 112, 3072 to 128, 4096 to 128, 7680 to 192, 15360 to 256, 512 to null)
        for ((bits, level) in expected) {
            val p = one("RSA", KPG, mapOf("keySize" to bits.toString()))
            assertEquals(level, p.classicalLevel, "RSA-$bits")
            assertEquals(0, p.nistQLevel, "RSA-$bits")
        }
        assertNull(one("RSA", KPG).classicalLevel, "size unknown")
    }

    @Test
    fun `ECDSA P-256, P-384, P-521`() {
        check(one("SHA256withECDSA", SIGNATURE, mapOf("curve" to "P-256")), "1.2.840.10045.4.3.2", 128, 0, Taxonomy.ECC)
        check(one("SHA384withECDSA", SIGNATURE, mapOf("curve" to "P-384")), "1.2.840.10045.4.3.3", 192, 0, Taxonomy.ECC)
        check(one("SHA512withECDSA", SIGNATURE, mapOf("curve" to "P-521")), "1.2.840.10045.4.3.4", 256, 0, Taxonomy.ECC)
        check(one("EC", KPG, mapOf("curve" to "P-256")), "1.2.840.10045.2.1", 128, 0, Taxonomy.ECC, "ecPublicKey")
    }

    @Test
    fun `X25519, X448, Ed25519, Ed448`() {
        check(one("X25519", KEY_AGREEMENT), "1.3.101.110", 128, 0, Taxonomy.ECC)
        check(one("X448", KEY_AGREEMENT), "1.3.101.111", 224, 0, Taxonomy.ECC)
        check(one("Ed25519", SIGNATURE), "1.3.101.112", 128, 0, Taxonomy.ECC)
        check(one("Ed448", SIGNATURE), "1.3.101.113", 224, 0, Taxonomy.ECC)
    }

    @Test
    fun `DSA by size as RSA`() {
        check(one("DSA", KPG, mapOf("keySize" to "2048")), "1.2.840.10040.4.1", 112, 0, Taxonomy.DSA)
        check(one("DSA", KPG, mapOf("keySize" to "1024")), "1.2.840.10040.4.1", 80, 0, Taxonomy.DSA)
    }

    @Test
    fun `ML-KEM-512, 768, 1024`() {
        check(one("ML-KEM-512", KPG), "2.16.840.1.101.3.4.4.1", null, 1, Taxonomy.PQC)
        check(one("ML-KEM-768", KPG), "2.16.840.1.101.3.4.4.2", null, 3, Taxonomy.PQC)
        check(one("ML-KEM-1024", KPG), "2.16.840.1.101.3.4.4.3", null, 5, Taxonomy.PQC)
        assertEquals("768", one("ML-KEM-768", KPG).paramSet)
    }

    @Test
    fun `ML-DSA-44, 65, 87`() {
        check(one("ML-DSA-44", SIGNATURE), "2.16.840.1.101.3.4.3.17", null, 2, Taxonomy.PQC)
        check(one("ML-DSA-65", SIGNATURE), "2.16.840.1.101.3.4.3.18", null, 3, Taxonomy.PQC)
        check(one("ML-DSA-87", SIGNATURE), "2.16.840.1.101.3.4.3.19", null, 5, Taxonomy.PQC)
    }

    @Test
    fun `quantum-vulnerable algorithms outside the table rows get 0, others without a row get none`() {
        assertEquals(0, one("DH", KEY_AGREEMENT).nistQLevel)
        assertEquals(0, one("ECDH", KEY_AGREEMENT).nistQLevel)
        assertNull(one("RC4").nistQLevel)
        assertNull(one("SHA-224", DIGEST).nistQLevel)
    }
}
