package dev.cbomatic.engine.normalise

import dev.cbomatic.api.AlgFlag
import dev.cbomatic.api.AndroidDefaults
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.ExperimentalCbomaticApi
import dev.cbomatic.engine.normalise.Norm.CIPHER
import dev.cbomatic.engine.normalise.Norm.DIGEST
import dev.cbomatic.engine.normalise.Norm.KEYGEN
import dev.cbomatic.engine.normalise.Norm.MAC
import dev.cbomatic.engine.normalise.Norm.SIGNATURE
import dev.cbomatic.engine.normalise.Norm.SKF
import dev.cbomatic.engine.normalise.Norm.one
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** A.14 grammar and the RSA padding and signature table (v0.1, names only): one test per table row and padding form. */
class PaddingGrammarTest {

    // ---- A.14 RSA padding table ----

    @Test
    fun `row PKCS1Padding with ECB and NONE never sets mode`() {
        for (raw in listOf("RSA/ECB/PKCS1Padding", "RSA/NONE/PKCS1Padding")) {
            val p = one(raw)
            assertEquals("RSAES-PKCS1", p.family)
            assertEquals("pkcs1v15", p.padding)
            assertNull(p.mode)
            assertNull(p.digest)
            assertNull(p.mgfDigest)
        }
        assertEquals(Norm.identity(one("RSA/ECB/PKCS1Padding")), Norm.identity(one("RSA/NONE/PKCS1Padding")))
    }

    @Test
    fun `row OAEPPadding uses JCA default parameters`() {
        val p = one("RSA/ECB/OAEPPadding")
        assertEquals("RSAES-OAEP", p.family)
        assertEquals("oaep", p.padding)
        assertEquals("SHA-1", p.digest)
        assertEquals("SHA-1", p.mgfDigest)
        assertTrue(p.properties.isEmpty())
    }

    @Test
    fun `row OAEPWith D AndMGF1Padding uses the Android MGF1 default (M0 F2)`() {
        for ((raw, d) in listOf(
            "RSA/ECB/OAEPWithSHA-1AndMGF1Padding" to "SHA-1",
            "RSA/ECB/OAEPWithSHA-256AndMGF1Padding" to "SHA-256",
            "RSA/ECB/OAEPWithSHA-384AndMGF1Padding" to "SHA-384",
            "RSA/NONE/OAEPWithSHA512AndMGF1Padding" to "SHA-512",
        )) {
            val p = one(raw)
            assertEquals("RSAES-OAEP", p.family, raw)
            assertEquals("oaep", p.padding, raw)
            assertEquals(d, p.digest, raw)
            assertEquals(d, p.mgfDigest, raw)
            assertEquals(mapOf(Normaliser.MGF1_DEFAULT to "true"), p.properties.toMap(), raw)
            assertNull(p.mode, raw)
        }
    }

    @Test
    @OptIn(ExperimentalCbomaticApi::class)
    fun `OAEP MGF1 default follows defaults_yaml when set to sha-1`() {
        val sha1 = AndroidDefaults(Norm.android.cipher, oaepMgf1SameAsOaep = false, keystoreKeySize = Norm.android.keystoreKeySize)
        val p = Normaliser(Norm.registry, sha1).normalise(Norm.use(ArgValue.Const("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"))).single()
        assertEquals("SHA-256", p.digest)
        assertEquals("SHA-1", p.mgfDigest)
        assertEquals("RSA-OAEP-SHA-256-MGF1-SHA-1", p.registryName)
        assertEquals("true", p.properties[Normaliser.MGF1_DEFAULT])
    }

    @Test
    fun `OAEP MGF1 digest supplied by the DEX pass is used`() {
        val p = one("RSA/ECB/OAEPWithSHA-256AndMGF1Padding", CIPHER, mapOf("mgfDigest" to "SHA-256", "mgf1Default" to "true"))
        assertEquals("SHA-256", p.mgfDigest)
        assertEquals("true", p.properties[Normaliser.MGF1_DEFAULT])
    }

    @Test
    fun `row NoPadding is raw RSA without a family`() {
        val p = one("RSA/ECB/NoPadding", CIPHER, mapOf("keySize" to "2048"))
        assertNull(p.family)
        assertEquals("raw", p.padding)
        assertEquals("pke", p.primitive)
        assertEquals("RSA-2048", p.registryName)
    }

    @Test
    fun `row bare RSA is raw on Android and flags the provider default`() {
        val p = one("RSA", CIPHER, mapOf("mode" to "ECB", "padding" to "NoPadding"), listOf(AlgFlag.PROVIDER_DEFAULT_PADDING))
        assertNull(p.family)
        assertEquals("raw", p.padding)
        assertNull(p.mode)
        assertTrue(AlgFlag.PROVIDER_DEFAULT_PADDING in p.flags)
        assertTrue(AlgFlag.PROVIDER_DEFAULT_PADDING in one("RSA").flags, "set by the normaliser alone too")
    }

    @Test
    fun `row D withRSA is RSASSA-PKCS1`() {
        for ((raw, d) in listOf("SHA1withRSA" to "SHA-1", "SHA256withRSA" to "SHA-256", "SHA384WithRSA" to "SHA-384", "SHA512withRSA" to "SHA-512", "MD5withRSA" to "MD5")) {
            val p = one(raw, SIGNATURE)
            assertEquals("RSASSA-PKCS1", p.family, raw)
            assertEquals("pkcs1v15", p.padding, raw)
            assertEquals(d, p.digest, raw)
            assertNull(p.mgfDigest, raw)
        }
    }

    @Test
    fun `row D withRSA PSS and D withRSAandMGF1 are RSASSA-PSS with pss property`() {
        for (raw in listOf("SHA384withRSA/PSS", "SHA384withRSAandMGF1", "SHA-384withRSA/PSS")) {
            val p = one(raw, SIGNATURE)
            assertEquals("RSASSA-PSS", p.family, raw)
            assertEquals("other", p.padding, raw)
            assertEquals("pss", p.properties[Normaliser.PADDING], raw)
            assertEquals("SHA-384", p.digest, raw)
            assertEquals("SHA-384", p.mgfDigest, raw)
        }
        assertEquals(Norm.identity(one("SHA384withRSA/PSS", SIGNATURE)), Norm.identity(one("SHA384withRSAandMGF1", SIGNATURE)))
    }

    @Test
    fun `row RSASSA-PSS has runtime digests`() {
        val p = one("RSASSA-PSS", SIGNATURE)
        assertEquals("RSASSA-PSS", p.family)
        assertEquals("other", p.padding)
        assertEquals("pss", p.properties[Normaliser.PADDING])
        assertEquals("runtime", p.digest)
        assertEquals("runtime", p.mgfDigest)
    }

    @Test
    fun `row untracked OAEPParameterSpec makes both digests runtime`() {
        val use = Norm.use(
            ArgValue.Const("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"), CIPHER,
            mapOf("digest" to ArgValue.Runtime, "mgfDigest" to ArgValue.Runtime),
        )
        val p = Norm.normaliser.normalise(use).single()
        assertEquals("runtime", p.digest)
        assertEquals("runtime", p.mgfDigest)
        assertEquals("RSA-OAEP", p.registryName)
        assertTrue(p.properties.isEmpty())
    }

    // ---- grammar ----

    @Test
    fun `digests are canonicalised`() {
        val cases = mapOf(
            "SHA" to "SHA-1", "SHA1" to "SHA-1", "SHA-1" to "SHA-1", "SHA224" to "SHA-224", "SHA256" to "SHA-256", "sha-256" to "SHA-256",
            "SHA384" to "SHA-384", "SHA512" to "SHA-512", "SHA512/256" to "SHA-512/256", "SHA-512/256" to "SHA-512/256",
            "SHA3-256" to "SHA3-256", "SHA3-384" to "SHA3-384", "SHA3-512" to "SHA3-512", "MD5" to "MD5",
        )
        for ((raw, canonical) in cases) {
            val p = one(raw, DIGEST)
            assertEquals(canonical, p.registryName, raw)
            assertEquals("hash", p.primitive, raw)
        }
    }

    @Test
    fun `signature grammar variants`() {
        val p1363 = one("SHA256withECDSAinP1363Format", SIGNATURE)
        assertEquals("ECDSA", p1363.family)
        assertEquals("SHA-256", p1363.digest)
        assertEquals("p1363", p1363.properties[Normaliser.ENCODING])
        assertEquals(Norm.identity(one("SHA256withECDSA", SIGNATURE)), Norm.identity(p1363), "treated as SHA256withECDSA")

        val none = one("NONEwithRSA", SIGNATURE)
        assertEquals("RSASSA-PKCS1", none.family)
        assertNull(none.digest)

        val dsa = one("SHA256withDSA", SIGNATURE)
        assertEquals("DSA", dsa.family)
        assertEquals("SHA-256", dsa.digest)

        for ((raw, name) in listOf("Ed25519" to "Ed25519", "Ed448" to "Ed448")) {
            val p = one(raw, SIGNATURE)
            assertEquals("EdDSA", p.family)
            assertEquals(name, p.registryName)
        }
        val eddsa = one("EdDSA", SIGNATURE)
        assertEquals("EdDSA", eddsa.family)
        assertNull(eddsa.registryName, "curve not known")
    }

    @Test
    fun `mac and kdf grammar`() {
        for ((raw, d) in listOf("HmacSHA1" to "SHA-1", "HmacSHA256" to "SHA-256", "HmacSHA384" to "SHA-384", "HmacSHA512" to "SHA-512", "HmacMD5" to "MD5")) {
            val p = one(raw, MAC)
            assertEquals("HMAC", p.family, raw)
            assertEquals("HMAC-$d", p.registryName, raw)
        }
        assertEquals("PBKDF2-SHA-1", one("PBKDF2WithHmacSHA1", SKF).registryName)
        assertEquals("PBKDF2-SHA-1", one("PBKDF2WithHmacSHA1And8bit", SKF).registryName)
        val pbe = one("PBEWithMD5AndDES", SKF)
        assertEquals("PBE", pbe.base)
        assertEquals("kdf", pbe.primitive)
        assertEquals("MD5", pbe.digest)
        assertNull(pbe.family, "PBES1/PBES2/PKCS#12 not decidable from the name")
        assertEquals("SHA-256", one("PBEWithHmacSHA256AndAES_256", SKF).digest)
        assertEquals("HKDF-SHA-256", one("HKDF-SHA256", KEYGEN).registryName)
        assertEquals("HKDF", one("HKDF", KEYGEN).family)
    }

    @Test
    fun `base tokens and aliases`() {
        val aes = one("AES_128/GCM/NoPadding")
        assertEquals("AES", aes.base)
        assertEquals(128, aes.keySize)
        assertEquals("AES-128-GCM", aes.registryName)
        assertEquals("AES-256-CBC", one("AES_256/CBC/PKCS7Padding").registryName)

        for (raw in listOf("DESede/CBC/PKCS5Padding", "TripleDES/CBC/PKCS5Padding", "3DES/CBC/PKCS5Padding")) {
            val p = one(raw)
            assertEquals("DESEDE", p.base, raw)
            assertEquals("3DES", p.family, raw)
            assertEquals("pkcs5", p.padding, "$raw: 8-byte block, real PKCS#5")
        }
        assertEquals(112, ValueTable.desedeKeySizeForBytes(16))
        assertEquals(168, ValueTable.desedeKeySizeForBytes(24))
        assertNull(ValueTable.desedeKeySizeForBytes(8))

        assertEquals("RC4", one("ARCFOUR").base)
        assertEquals("stream-cipher", one("RC4").primitive)
        assertEquals("BLOWFISH", one("Blowfish/CBC/PKCS5Padding").base)
        assertEquals("RC2", one("RC2/CBC/PKCS5Padding").base)
        assertEquals("CHACHA20", one("ChaCha20/Poly1305/NoPadding").base)
        assertEquals("ChaCha20-Poly1305", one("ChaCha20-Poly1305").registryName)
        assertEquals("stream-cipher", one("ChaCha20", CIPHER).primitive)
        assertEquals("SHA1PRNG", one("SHA1PRNG", Norm.RANDOM).base)
        assertEquals("NATIVEPRNG", one("NativePRNGNonBlocking", Norm.RANDOM).base)
        assertEquals("DRBG", one("DRBG", Norm.RANDOM).base)
        assertEquals("ECIES", one("ECIES", CIPHER).family)
        assertEquals("FFDH", one("DH", Norm.KEY_AGREEMENT).family)
        assertEquals("ML-DSA-65", one("ML-DSA-65", Norm.KPG).registryName)
        assertEquals("SLH-DSA-SHA2-128s", one("SLH-DSA-SHA2-128S", SIGNATURE).registryName)
        assertEquals("Argon2id", one("Argon2id", SKF).registryName)
        assertEquals("scrypt", one("SCRYPT", SKF).registryName)
    }

    @Test
    fun `whitespace and case are ignored`() {
        assertEquals(Norm.identity(one("AES/GCM/NoPadding")), Norm.identity(one("  aes/gcm/nopadding ")))
        assertEquals("AES-GCM", one("aes/gcm/nopadding").registryName)
        assertEquals("RSA-PKCS1-1.5-SHA-256", one("sha256WITHrsa", SIGNATURE).registryName)
    }
}
