package dev.cbomatic.engine.normalise

import dev.cbomatic.api.AlgorithmProps
import dev.cbomatic.engine.normalise.Norm.CIPHER
import dev.cbomatic.engine.normalise.Norm.DIGEST
import dev.cbomatic.engine.normalise.Norm.KEYGEN
import dev.cbomatic.engine.normalise.Norm.KEY_AGREEMENT
import dev.cbomatic.engine.normalise.Norm.KPG
import dev.cbomatic.engine.normalise.Norm.MAC
import dev.cbomatic.engine.normalise.Norm.RANDOM
import dev.cbomatic.engine.normalise.Norm.SIGNATURE
import dev.cbomatic.engine.normalise.Norm.SKF
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * A.14: every value the normaliser emits (primitive, mode, padding, algorithmFamily, ellipticCurve, cryptoFunctions)
 * is in the enums of the vendored CycloneDX 1.7.2 registry, and every registry name of a decided family matches one of
 * that family's `cryptography-defs.json` patterns. The enums come from the generated `algorithms.json`;
 * RegistryGeneratorTest (`:tools`) proves that file equals a fresh run over the vendored files.
 */
class RegistryEnumTest {
    private val r = Norm.registry

    /** Every input form the normaliser knows, on its usual sink, with the parameters that change the output. */
    private val corpus: List<AlgorithmProps> = buildList {
        val modes = listOf("ECB", "CBC", "CTR", "OFB", "CFB", "CFB8", "GCM", "CCM", "XTS", "CTS", "SIV", "OCB", "GCM-SIV", "KW", "KWP", "NONE", "PCBC")
        val paddings = listOf("NoPadding", "PKCS5Padding", "PKCS7Padding", "ISO10126Padding")
        for (alg in listOf("AES", "AES_128", "AES_192", "AES_256", "DES", "DESede", "Blowfish", "RC2", "RC4")) {
            for (m in modes) for (p in paddings) addAll(Norm.all("$alg/$m/$p", CIPHER, mapOf("functions" to "decrypt,encrypt,unwrap,wrap")))
            addAll(Norm.all(alg, CIPHER))
            addAll(Norm.all(alg, KEYGEN, mapOf("keySize" to "128", "functions" to "keygen")))
        }
        for (p in listOf("PKCS1Padding", "OAEPPadding", "OAEPWithSHA-1AndMGF1Padding", "OAEPWithSHA-256AndMGF1Padding", "OAEPWithSHA-512AndMGF1Padding", "NoPadding", "ISO9796-1Padding")) {
            addAll(Norm.all("RSA/ECB/$p", CIPHER, mapOf("keySize" to "2048", "functions" to "encrypt")))
            addAll(Norm.all("RSA/NONE/$p", CIPHER))
        }
        addAll(Norm.all("RSA", CIPHER))
        for (d in listOf("NONE", "MD5", "SHA1", "SHA224", "SHA256", "SHA384", "SHA512", "SHA3-256")) {
            for (k in listOf("RSA", "RSA/PSS", "RSAandMGF1", "ECDSA", "ECDSAinP1363Format", "DSA")) {
                addAll(Norm.all("${d}with$k", SIGNATURE, mapOf("functions" to "sign,verify", "curve" to "P-256", "keySize" to "2048")))
            }
        }
        listOf("RSASSA-PSS", "Ed25519", "Ed448", "EdDSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHAKE-256F").forEach { addAll(Norm.all(it, SIGNATURE, mapOf("functions" to "verify"))) }
        listOf("MD5", "SHA", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA-512/256", "SHA3-256", "SHA3-384", "SHA3-512").forEach { addAll(Norm.all(it, DIGEST, mapOf("functions" to "digest"))) }
        listOf("HmacMD5", "HmacSHA1", "HmacSHA224", "HmacSHA256", "HmacSHA384", "HmacSHA512").forEach {
            addAll(Norm.all(it, MAC, mapOf("functions" to "tag")))
            addAll(Norm.all(it, KEYGEN, mapOf("functions" to "keygen")))
        }
        listOf("PBKDF2WithHmacSHA1", "PBKDF2WithHmacSHA256", "PBKDF2WithHmacSHA512", "PBKDF2WithHmacSHA1And8bit", "PBEWithMD5AndDES", "PBEWithHmacSHA256AndAES_256", "SCRYPT", "Argon2id", "Argon2", "HKDF", "HKDF-SHA256", "DESede", "AES")
            .forEach { addAll(Norm.all(it, SKF, mapOf("functions" to "keyderive"))) }
        for (curve in listOf("secp256r1", "P-384", "secp521r1", "secp256k1", "X25519", "X448", "brainpoolP256r1")) {
            listOf("EC", "ECDSA", "ECDH", "ECIES", "XDH", "EdDSA").forEach { addAll(Norm.all(it, KPG, mapOf("curve" to curve, "functions" to "keygen"))) }
            listOf("ECDH", "XDH").forEach { addAll(Norm.all(it, KEY_AGREEMENT, mapOf("curve" to curve, "functions" to "keyderive"))) }
        }
        listOf("RSA", "DSA", "DH", "DiffieHellman", "EC", "X25519", "X448", "Ed25519", "Ed448", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ML-KEM", "ML-DSA")
            .forEach { addAll(Norm.all(it, KPG, mapOf("keySize" to "2048", "functions" to "keygen"))) }
        listOf("ChaCha20/Poly1305/NoPadding", "ChaCha20-Poly1305", "ChaCha20", "ChaCha20/None/NoPadding", "AESWrap", "AESWrapPad", "ECIES", "Nonsense/X/Y")
            .forEach { addAll(Norm.all(it, CIPHER, mapOf("functions" to "encrypt"))) }
        listOf("SHA1PRNG", "DRBG", "NativePRNG", "Windows-PRNG").forEach { addAll(Norm.all(it, RANDOM)) }
    }

    @Test
    fun `corpus is broad`() {
        assertTrue(corpus.size > 500, "corpus size ${corpus.size}")
        assertTrue(corpus.mapNotNull { it.family }.toSet().size >= 25, "families covered")
    }

    @Test
    fun `primitive values are in the 1_7 enum`() {
        corpus.forEach { assertTrue(it.primitive in r.enums.primitive, "${it.raw}: primitive ${it.primitive}") }
    }

    @Test
    fun `mode values are in the 1_7 enum`() {
        corpus.mapNotNull { p -> p.mode?.let { p to it } }.forEach { (p, m) -> assertTrue(m in r.enums.mode, "${p.raw}: mode $m") }
    }

    @Test
    fun `padding values are in the 1_7 enum`() {
        corpus.mapNotNull { p -> p.padding?.let { p to it } }.forEach { (p, v) -> assertTrue(v in r.enums.padding, "${p.raw}: padding $v") }
    }

    @Test
    fun `algorithmFamily values are in the 1_7 enum`() {
        corpus.mapNotNull { p -> p.family?.let { p to it } }.forEach { (p, f) -> assertTrue(f in r.enums.algorithmFamily, "${p.raw}: family $f") }
    }

    @Test
    fun `ellipticCurve values are in the 1_7 enum`() {
        val curves = corpus.mapNotNull { p -> p.curve?.let { p to it } }
        assertTrue(curves.isNotEmpty())
        curves.forEach { (p, c) -> assertTrue(c in r.enums.ellipticCurve, "${p.raw}: curve $c") }
        listOf("nist/P-256", "nist/P-384", "nist/P-521", "secg/secp256k1", "other/Curve25519", "other/Curve448").forEach {
            assertTrue(it in r.enums.ellipticCurve, it)
        }
    }

    @Test
    fun `cryptoFunctions values are in the 1_7 enum`() {
        val fns = corpus.flatMap { Normaliser.cryptoFunctions(it.functions) }.toSet()
        assertTrue("encrypt" in fns && "keygen" in fns && "verify" in fns)
        fns.forEach { assertTrue(it in r.enums.cryptoFunctions, "cryptoFunction $it") }
    }

    @Test
    fun `registry names of decided families match the family's cryptography-defs pattern`() {
        val named = corpus.filter { it.family != null && it.registryName != null }
        assertTrue(named.size > 200, "named ${named.size}")
        for (p in named) {
            val family = p.family ?: continue
            val name = p.registryName ?: continue
            assertTrue(r.nameMatches(family, name), "${p.raw}: '$name' matches no $family pattern")
        }
    }

    @Test
    fun `pattern compiler follows the cryptography-defs syntax`() {
        assertTrue(r.nameMatches("AES", "AES-128-GCM"))
        assertTrue(r.nameMatches("AES", "AES-GCM"))
        // {placeholders} accept any text, so "AES-127-GCM" would match via [-{padding}][-{ivlen}]; the fixed parts still count.
        assertFalse(r.nameMatches("AES", "AEZ-128-GCM"))
        assertFalse(r.nameMatches("RSASSA-PKCS1", "RSA-PSS-SHA-256"))
        assertTrue(r.nameMatches("RSAES-OAEP", "RSA-OAEP-SHA-256-MGF1-SHA-1-2048"), "DESIGN §5.2 example")
        assertTrue(r.nameMatches("ECDSA", "ECDSA-P-256-SHA-256"), "DESIGN §5.2 example")
        assertTrue(r.nameMatches("ML-KEM", "ML-KEM-768"), "DESIGN §5.2 example")
        assertFalse(r.nameMatches("ML-KEM", "ML-KEM-769"))
        assertTrue(r.nameMatches("ECDH", "x25519"))
        assertFalse(r.nameMatches("ECDH", "X25519"), "patterns are case-sensitive")
    }

    @Test
    fun `bundled table records its source`() {
        assertEquals("1.7.2", r.source.tag)
        assertEquals("349314a9d7671d7d2ca5b711a725f49a73979da6", r.source.commit)
        assertEquals("2026-02-24T00:00:00Z", r.lastUpdated)
        assertEquals("cc1708791ff88378893d75928a48568d92e25f010c8bdd5eda403470a1961146", r.source.sha256["cryptography-defs.json"])
        assertFalse(r.family("TLS-PRF")?.inFamilyEnum ?: true, "1.7.2 enum lacks TLS-PRF")
    }

    @Test
    fun `a family the enum lacks is never written`() {
        corpus.mapNotNull { it.family }.forEach { assertTrue(r.family(it)?.inFamilyEnum == true, it) }
    }
}
