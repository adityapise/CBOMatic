package dev.cbomatic.engine.normalise

import dev.cbomatic.api.AlgFlag
import dev.cbomatic.api.AlgorithmProps
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.Hndl
import dev.cbomatic.api.Taxonomy
import dev.cbomatic.engine.normalise.Norm.CIPHER
import dev.cbomatic.engine.normalise.Norm.DIGEST
import dev.cbomatic.engine.normalise.Norm.KEYSTORE
import dev.cbomatic.engine.normalise.Norm.KEY_AGREEMENT
import dev.cbomatic.engine.normalise.Norm.KPG
import dev.cbomatic.engine.normalise.Norm.MAC
import dev.cbomatic.engine.normalise.Norm.RANDOM
import dev.cbomatic.engine.normalise.Norm.SIGNATURE
import dev.cbomatic.engine.normalise.Norm.SKF
import dev.cbomatic.engine.normalise.Norm.one
import java.util.stream.Stream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource

/** DESIGN §5.2 mapping table: one case per row (table-driven), plus encodings, unknown strings and hndl. */
class NormaliserMappingTest {

    /** One §5.2 row: input, sink, parameters, and the expected CycloneDX fields (null = omitted). */
    data class Row(
        val label: String,
        val raw: String,
        val sink: String = CIPHER,
        val params: Map<String, String> = emptyMap(),
        val primitive: String,
        val family: String? = null,
        val mode: String? = null,
        val padding: String? = null,
        val digest: String? = null,
        val mgfDigest: String? = null,
        val name: String? = null,
        val taxonomy: Taxonomy,
        val properties: Map<String, String> = emptyMap(),
        val flags: List<AlgFlag> = emptyList(),
    ) {
        override fun toString() = label
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("rows")
    fun `section 5_2 mapping row`(row: Row) {
        val p = one(row.raw, row.sink, row.params)
        assertEquals(row.primitive, p.primitive, "primitive")
        assertEquals(row.family, p.family, "family")
        assertEquals(row.mode, p.mode, "mode")
        assertEquals(row.padding, p.padding, "padding")
        assertEquals(row.digest, p.digest, "digest")
        assertEquals(row.mgfDigest, p.mgfDigest, "mgfDigest")
        if (row.name != null) assertEquals(row.name, p.registryName, "name")
        assertEquals(row.taxonomy, p.taxonomy, "taxonomy")
        assertEquals(row.properties, p.properties.toMap(), "properties")
        assertTrue(p.flags.containsAll(row.flags), "flags ${p.flags}")
        assertEquals(row.raw, p.raw, "raw kept verbatim")
    }

    companion object {
        @JvmStatic
        fun rows(): Stream<Arguments> = listOf(
            Row("AES/GCM/NoPadding", "AES/GCM/NoPadding", params = mapOf("keySize" to "128"), primitive = "ae", family = "AES", mode = "gcm", name = "AES-128-GCM", taxonomy = Taxonomy.SYM),
            Row("AES/CBC/PKCS5Padding", "AES/CBC/PKCS5Padding", primitive = "block-cipher", family = "AES", mode = "cbc", padding = "pkcs7", name = "AES-CBC", taxonomy = Taxonomy.SYM),
            // The DEX pass fills mode/padding of a bare name from defaults.yaml (P06b); the normaliser also does it alone.
            Row("AES bare (DEX params)", "AES", params = mapOf("mode" to "ECB", "padding" to "PKCS5Padding"), primitive = "block-cipher", family = "AES", mode = "ecb", padding = "pkcs7", name = "AES-ECB", taxonomy = Taxonomy.SYM),
            Row("AES bare (defaults only)", "AES", primitive = "block-cipher", family = "AES", mode = "ecb", padding = "pkcs7", name = "AES-ECB", taxonomy = Taxonomy.SYM, flags = listOf(AlgFlag.DEFAULTED_MODE)),
            Row("AES/XTS", "AES/XTS/NoPadding", primitive = "block-cipher", family = "AES", mode = "other", name = "AES-XTS", taxonomy = Taxonomy.SYM),
            Row("AES/CTS", "AES/CTS/NoPadding", primitive = "block-cipher", family = "AES", mode = "other", name = "AES-CTS", taxonomy = Taxonomy.SYM),
            Row("AES/SIV", "AES/SIV/NoPadding", primitive = "ae", family = "AES", mode = "other", name = "AES-SIV", taxonomy = Taxonomy.SYM),
            Row("AES/OCB", "AES/OCB/NoPadding", primitive = "ae", family = "AES", mode = "other", name = "AES-OCB", taxonomy = Taxonomy.SYM),
            Row("AESWrap", "AESWrap", primitive = "key-wrap", family = "AES", name = "AES-KW", taxonomy = Taxonomy.SYM),
            Row("AES/KW", "AES/KW/NoPadding", primitive = "key-wrap", family = "AES", name = "AES-KW", taxonomy = Taxonomy.SYM),
            Row("RSA/ECB/OAEPPadding", "RSA/ECB/OAEPPadding", primitive = "pke", family = "RSAES-OAEP", padding = "oaep", digest = "SHA-1", mgfDigest = "SHA-1", name = "RSA-OAEP-SHA-1-MGF1-SHA-1", taxonomy = Taxonomy.RSA),
            Row(
                "RSA/ECB/OAEPWithSHA-256AndMGF1Padding (no spec)", "RSA/ECB/OAEPWithSHA-256AndMGF1Padding", params = mapOf("keySize" to "2048"),
                primitive = "pke", family = "RSAES-OAEP", padding = "oaep", digest = "SHA-256", mgfDigest = "SHA-256",
                name = "RSA-OAEP-SHA-256-MGF1-SHA-256-2048", taxonomy = Taxonomy.RSA, properties = mapOf(Normaliser.MGF1_DEFAULT to "true"),
            ),
            Row("RSA/ECB/PKCS1Padding", "RSA/ECB/PKCS1Padding", primitive = "pke", family = "RSAES-PKCS1", padding = "pkcs1v15", name = "RSA-PKCS1-1.5", taxonomy = Taxonomy.RSA),
            Row("RSA/NONE/PKCS1Padding", "RSA/NONE/PKCS1Padding", primitive = "pke", family = "RSAES-PKCS1", padding = "pkcs1v15", name = "RSA-PKCS1-1.5", taxonomy = Taxonomy.RSA),
            Row("RSA/ECB/NoPadding", "RSA/ECB/NoPadding", primitive = "pke", padding = "raw", name = "RSA", taxonomy = Taxonomy.RSA),
            Row("SHA256withRSA", "SHA256withRSA", SIGNATURE, primitive = "signature", family = "RSASSA-PKCS1", padding = "pkcs1v15", digest = "SHA-256", name = "RSA-PKCS1-1.5-SHA-256", taxonomy = Taxonomy.RSA),
            Row(
                "SHA256withRSA/PSS", "SHA256withRSA/PSS", SIGNATURE, primitive = "signature", family = "RSASSA-PSS", padding = "other", digest = "SHA-256", mgfDigest = "SHA-256",
                name = "RSA-PSS-SHA-256-MGF1-SHA-256", taxonomy = Taxonomy.RSA, properties = mapOf(Normaliser.PADDING to "pss"),
            ),
            Row(
                "SHA256withRSAandMGF1", "SHA256withRSAandMGF1", SIGNATURE, primitive = "signature", family = "RSASSA-PSS", padding = "other", digest = "SHA-256", mgfDigest = "SHA-256",
                name = "RSA-PSS-SHA-256-MGF1-SHA-256", taxonomy = Taxonomy.RSA, properties = mapOf(Normaliser.PADDING to "pss"),
            ),
            Row(
                "RSASSA-PSS", "RSASSA-PSS", SIGNATURE, primitive = "signature", family = "RSASSA-PSS", padding = "other", digest = "runtime", mgfDigest = "runtime",
                name = "RSA-PSS", taxonomy = Taxonomy.RSA, properties = mapOf(Normaliser.PADDING to "pss"),
            ),
            Row("SHA256withECDSA", "SHA256withECDSA", SIGNATURE, primitive = "signature", family = "ECDSA", digest = "SHA-256", name = "ECDSA-SHA-256", taxonomy = Taxonomy.ECC),
            Row("HmacSHA256", "HmacSHA256", MAC, primitive = "mac", family = "HMAC", digest = "SHA-256", name = "HMAC-SHA-256", taxonomy = Taxonomy.MAC),
            Row("PBKDF2WithHmacSHA256", "PBKDF2WithHmacSHA256", SKF, primitive = "kdf", family = "PBKDF2", digest = "SHA-256", name = "PBKDF2-SHA-256", taxonomy = Taxonomy.KDF),
            Row("ECDH", "ECDH", KEY_AGREEMENT, primitive = "key-agree", family = "ECDH", name = "ECDH", taxonomy = Taxonomy.ECC),
            Row("X25519", "X25519", KEY_AGREEMENT, primitive = "key-agree", family = "ECDH", name = "x25519", taxonomy = Taxonomy.ECC),
            Row("XDH", "XDH", KEY_AGREEMENT, primitive = "key-agree", family = "ECDH", taxonomy = Taxonomy.ECC),
            Row("ML-KEM-512", "ML-KEM-512", KPG, primitive = "kem", family = "ML-KEM", name = "ML-KEM-512", taxonomy = Taxonomy.PQC),
            Row("ML-KEM-768", "ML-KEM-768", KPG, primitive = "kem", family = "ML-KEM", name = "ML-KEM-768", taxonomy = Taxonomy.PQC),
            Row("ML-KEM-1024", "ML-KEM-1024", KPG, primitive = "kem", family = "ML-KEM", name = "ML-KEM-1024", taxonomy = Taxonomy.PQC),
            Row("SecureRandom SHA1PRNG", "SHA1PRNG", RANDOM, primitive = "drbg", taxonomy = Taxonomy.DRBG),
        ).map { Arguments.of(it) }.stream()
    }

    @Test
    fun `encodings produce no asset`() {
        for (e in listOf("Base64", "CRC32", "Adler32", "Hex", "crc-32")) {
            assertTrue(Norm.all(e, DIGEST).isEmpty(), e)
            assertTrue(Norm.all(e, CIPHER).isEmpty(), e)
        }
        // An encoding inside a value set is dropped; the real algorithm stays.
        val set = ArgValue.Possible(listOf(ArgValue.Const("Base64"), ArgValue.Const("SHA-256")))
        assertEquals(listOf("SHA-256"), Norm.normaliser.normalise(Norm.use(set, DIGEST)).map { it.registryName })
    }

    @Test
    fun `unknown string is kept verbatim with base UNKNOWN`() {
        val p = one("FooCipher/XYZ/Bar", CIPHER)
        assertEquals("FooCipher/XYZ/Bar", p.raw)
        assertEquals("UNKNOWN", p.base)
        assertNull(p.registryName)
        assertNull(p.family)
        assertEquals("unknown", p.primitive)
        assertEquals(Taxonomy.OTHER, p.taxonomy)
        assertEquals("signature", one("FooWithBar", SIGNATURE).primitive, "primitive implied by the sink")
    }

    @Test
    fun `family undecidable on key generation is omitted and the asset is named by size or curve`() {
        val rsa = one("RSA", KPG, mapOf("keySize" to "2048"))
        assertNull(rsa.family)
        assertEquals("other", rsa.primitive)
        assertEquals("RSA-2048", rsa.registryName)
        val ec = one("EC", KPG, mapOf("curve" to "secp256r1"))
        assertNull(ec.family)
        assertEquals("EC-P-256", ec.registryName)
    }

    @Test
    fun `value set gives one asset per value and runtime gives one UNKNOWN asset`() {
        val set = ArgValue.Possible(listOf(ArgValue.Const("AES/CBC/PKCS5Padding"), ArgValue.Const("AES/GCM/NoPadding")))
        assertEquals(listOf("AES-CBC", "AES-GCM"), Norm.normaliser.normalise(Norm.use(set)).map { it.registryName })
        val rt = Norm.normaliser.normalise(Norm.use(ArgValue.Runtime, SIGNATURE)).single()
        assertEquals(Normaliser.RUNTIME, rt.raw)
        assertEquals("UNKNOWN", rt.base)
        assertEquals("signature", rt.primitive)
    }

    @Test
    fun `KeyStore types are not algorithm assets`() {
        assertTrue(Norm.all("AndroidKeyStore", KEYSTORE).isEmpty())
        assertTrue(Norm.all("PKCS12", KEYSTORE).isEmpty())
    }

    @Test
    fun `cryptoFunctions lists only observed functions`() {
        val dec = one("AES/GCM/NoPadding", CIPHER, mapOf("functions" to "decrypt"))
        assertEquals(listOf("decrypt"), dec.functions)
        assertEquals(listOf("decrypt"), Normaliser.cryptoFunctions(dec.functions))
        assertEquals(emptyList(), one("AES/GCM/NoPadding").functions)
        assertEquals(listOf("decrypt", "encrypt"), Normaliser.cryptoFunctions(listOf("unwrap", "wrap")))
    }

    @Test
    fun `hndlExposure inputs`() {
        assertEquals(Hndl.YES, one("ECDH", KEY_AGREEMENT).hndl, "key agreement")
        assertEquals(Hndl.YES, one("X25519", KEY_AGREEMENT).hndl, "key agreement")
        assertEquals(Hndl.YES, one("ML-KEM-768", KPG).hndl, "KEM")
        assertEquals(Hndl.YES, one("RSA/ECB/OAEPPadding", CIPHER, mapOf("functions" to "encrypt")).hndl, "pke encrypt")
        assertEquals(Hndl.YES, one("RSA/ECB/PKCS1Padding", CIPHER, mapOf("functions" to "wrap")).hndl, "pke wrap")
        assertEquals(Hndl.UNKNOWN, one("RSA/ECB/PKCS1Padding", CIPHER, mapOf("functions" to "decrypt")).hndl, "pke decrypt only")
        assertEquals(Hndl.UNKNOWN, one("RSA/ECB/PKCS1Padding").hndl, "pke, no function observed")
        assertEquals(Hndl.NO, one("SHA256withRSA", SIGNATURE, mapOf("functions" to "verify")).hndl, "verify only")
        assertEquals(Hndl.UNKNOWN, one("SHA256withRSA", SIGNATURE, mapOf("functions" to "sign,verify")).hndl, "sign")
        assertEquals(Hndl.UNKNOWN, one("AES/GCM/NoPadding", CIPHER, mapOf("functions" to "encrypt")).hndl, "symmetric")
    }

    @Test
    fun `parameters and flags from the DEX pass are carried`() {
        val p: AlgorithmProps = Norm.normaliser.normalise(
            Norm.use(
                ArgValue.Const("AES/GCM/NoPadding"), CIPHER,
                mapOf("tagLen" to ArgValue.Const("96"), "keySize" to ArgValue.Const("256"), "keySizeSource" to ArgValue.Const("default")),
                listOf(AlgFlag.CONST_IV),
            ),
        ).single()
        assertEquals(96, p.tagLengthBits)
        assertEquals(256, p.keySize)
        assertEquals("default", p.keySizeSource)
        assertEquals(listOf(AlgFlag.CONST_IV), p.flags)
        assertEquals(600000, one("PBKDF2WithHmacSHA256", SKF, mapOf("iterations" to "600000")).iterations)
    }

    @Test
    fun `calls of JavaScript libraries get no platform default`() {
        fun script(raw: String, api: String, vararg params: Pair<String, String>): AlgorithmProps =
            Norm.normaliser.normalise(Norm.use(ArgValue.Const(raw), api, params.associate { it.first to ArgValue.Const(it.second) }, emptyList())).single()

        val bare = script("AES", "CryptoJS.AES.encrypt")
        assertEquals(listOf("AES", null, null, emptyList<AlgFlag>()), listOf(bare.base, bare.mode, bare.padding, bare.flags))
        val cbc = script("AES", "CryptoJS.AES.encrypt", "mode" to "CBC", "padding" to "Pkcs7Padding", "keySize" to "256")
        assertEquals(listOf("AES-256-CBC", "cbc", "pkcs7"), listOf(cbc.registryName, cbc.mode, cbc.padding))
        val gcm = script("AES", "forge.cipher.createCipher", "mode" to "GCM")
        assertEquals(listOf("AES-GCM", "gcm", null), listOf(gcm.registryName, gcm.mode, gcm.padding))
        val des = script("DESede", "CryptoJS.TripleDES.encrypt", "mode" to "CFB64", "keySize" to "168")
        assertEquals(listOf("3DES-168-CFB64", "cfb"), listOf(des.registryName, des.mode))
        val rsa = script("RSA", "JSEncrypt.encrypt", "padding" to "PKCS1Padding", "functions" to "encrypt")
        assertEquals(listOf("RSA", "pkcs1v15", null, emptyList<AlgFlag>()), listOf(rsa.base, rsa.padding, rsa.keySize, rsa.flags))
        val oaep = script("RSA", "JSEncrypt.encryptOAEP", "padding" to "OAEPWithSHA-256AndMGF1Padding", "mgfDigest" to "SHA-256")
        assertEquals(listOf("oaep", "SHA-256", "SHA-256"), listOf(oaep.padding, oaep.digest, oaep.mgfDigest))
        val open = script("PBKDF2", "CryptoJS.PBKDF2", "iterations" to "1000")
        assertEquals(listOf("PBKDF2", null, 1000), listOf(open.base, open.digest, open.iterations))
        assertEquals("SHA-512", script("PBKDF2WithHmacSHA512", "CryptoJS.PBKDF2").digest)
        val rabbit = script("Rabbit", "CryptoJS.Rabbit.encrypt")
        assertEquals(listOf("UNKNOWN", "Rabbit", "stream-cipher"), listOf(rabbit.base, rabbit.registryName, rabbit.primitive))
        assertEquals("SHA1", script("SHA1", "CryptoJS.SHA1").base)
        assertEquals("HMAC", script("HmacSHA256", "CryptoJS.HmacSHA256").base)
        // node-forge with a key that is not known: neither is claimed.
        val either = script("DES or 3DES", "forge.cipher.createCipher", "functions" to "encrypt")
        assertEquals(listOf("UNKNOWN", "DES or 3DES", null, null), listOf(either.base, either.raw, either.registryName, either.family))
        // Only the exact names count.
        assertEquals("UNKNOWN", script("PBKDF2", "CryptoJS.PBKDF2.x").base)
    }
}
