package dev.cbomatic.api

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals

/** One test per identity row of DESIGN §6.2 / A.2, with the expected key written out. */
class IdentityKeyTest {
    @Test
    fun `algorithm key in the 6_2 field order`() {
        assertEquals(
            "alg|aes-128-gcm|ae|128|-|gcm|-|-",
            IdentityKeys.algorithm("AES-128-GCM", "AES/GCM/NoPadding", "ae", 128, null, null, "GCM", null, null),
        )
        assertEquals(
            "alg|rsa-oaep-sha-256-mgf1-sha-1-2048|pke|2048|-|-|oaep|sha-256",
            IdentityKeys.algorithm("RSA-OAEP-SHA-256-MGF1-SHA-1-2048", "RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "pke", 2048, null, null, null, "OAEP", "SHA-256"),
        )
    }

    @Test
    fun `algorithm without size uses paramSet, else runtime`() {
        assertEquals("alg|sha1prng|drbg|runtime|-|-|-|-", IdentityKeys.algorithm("SHA1PRNG", "SHA1PRNG", "drbg", null, null, null, null, null, null))
        assertEquals("alg|ml-kem-768|kem|ml-kem-768|-|-|-|-", IdentityKeys.algorithm("ML-KEM-768", "ML-KEM", "kem", null, "ML-KEM-768", null, null, null, null))
    }

    @Test
    fun `unknown algorithm keeps its raw text byte for byte`() {
        assertEquals("alg|MyCipher/XYZ|other|runtime|-|-|-|-", IdentityKeys.algorithm(null, "  MyCipher/XYZ ", "other", null, null, null, null, null, null))
    }

    @Test
    fun `certificate key is the DER hash`() {
        assertEquals("cert|9f2cabcdef", IdentityKeys.certificate("9F2CABCDEF"))
    }

    @Test
    fun `key key is type and SPKI hash`() {
        assertEquals("key|public-key|0a1b", IdentityKeys.key("public-key", "0A1B"))
        assertEquals("key|private-key|-", IdentityKeys.key("private-key", null))
    }

    @Test
    fun `high-entropy secret key uses the hash`() {
        assertEquals("secret|aes|32|ab12", IdentityKeys.secretHighEntropy("AES", 32, "AB12"))
    }

    @Test
    fun `low-entropy secret key uses the owner kind and sink, never a hash`() {
        assertEquals(
            "secret|aes|16|low-entropy|app|javax.crypto.spec.secretkeyspec.<init>",
            IdentityKeys.secretLowEntropy("AES", 16, "APP", "javax.crypto.spec.SecretKeySpec.<init>"),
        )
        assertEquals(
            "secret|aes|16|low-entropy|LIBRARY:bouncy-castle|javax.crypto.spec.secretkeyspec.<init>",
            IdentityKeys.secretLowEntropy("AES", 16, "LIBRARY:bouncy-castle", "javax.crypto.spec.SecretKeySpec.<init>"),
        )
    }

    @Test
    fun `key template appends the algorithm fields and keeps the alias case`() {
        val alg = IdentityKeys.algorithm("AES-256-GCM", "AES", "ae", 256, null, null, "GCM", null, null)
        assertEquals("keydef|Auth_Key|aes-256-gcm|ae|256|-|gcm|-|-", IdentityKeys.keyTemplate("Auth_Key", alg))
        assertEquals("keydef|anon|aes-256-gcm|ae|256|-|gcm|-|-", IdentityKeys.keyTemplate(null, alg))
        assertFailsWith<IllegalArgumentException> { IdentityKeys.keyTemplate("a", "cert|00") }
    }

    @Test
    fun `pin key keeps the base64 case`() {
        assertEquals("pin|sha256|r/mIkG3eEpVdm+u/ko/cwxzOMo1bk4TyHIlByibiA5E=", IdentityKeys.pin("SHA256", "r/mIkG3eEpVdm+u/ko/cwxzOMo1bk4TyHIlByibiA5E="))
    }

    @Test
    fun `protocol key sorts lists or says platform-default`() {
        assertEquals("proto|tls|platform|platform-default|platform-default", IdentityKeys.protocol("tls", "platform", null, null))
        assertEquals(
            "proto|tls|bundled:conscrypt@2.5.2|tlsv1.2,tlsv1.3|tls_aes_128_gcm_sha256,tls_chacha20_poly1305_sha256",
            IdentityKeys.protocol("TLS", "bundled:conscrypt@2.5.2", listOf("TLSv1.3", "TLSv1.2"), listOf("TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256")),
        )
    }

    @Test
    fun `fields are escaped, trimmed and a missing value is a dash`() {
        assertEquals("alg|a%7Cb%25c|x|runtime|-|-|-|-", IdentityKeys.algorithm(" A|B%C ", "raw", "x", null, null, "  ", null, null, null))
    }

    @Test
    fun `A_2 worked examples match the golden file`() {
        val cert = "5bfecb31336fb778ea02b0f23731c4d24054700a094638c90dd565281bdb612d"
        val built = listOf(
            IdentityKeys.algorithm("AES-128-GCM", "AES/GCM/NoPadding", "ae", 128, null, null, "GCM", null, null) to DisplayNames.algorithm("AES-128-GCM", "AES/GCM/NoPadding"),
            IdentityKeys.algorithm("RSA-OAEP-SHA-256-MGF1-SHA-1-2048", "RSA", "pke", 2048, null, null, null, "OAEP", "SHA-256") to "RSA-OAEP-SHA-256-MGF1-SHA-1-2048",
            IdentityKeys.algorithm("SHA1PRNG", "SHA1PRNG", "drbg", null, null, null, null, null, null) to "SHA1PRNG",
            IdentityKeys.certificate(cert) to DisplayNames.certificate(null, listOf(CertRole.APK_SIGNER)),
            IdentityKeys.pin("sha256", "r/mIkG3eEpVdm+u/ko/cwxzOMo1bk4TyHIlByibiA5E=") to DisplayNames.pin("sha256"),
            IdentityKeys.protocol("tls", "platform", null, null) to DisplayNames.protocol("platform"),
            IdentityKeys.secretLowEntropy("aes", 16, "APP", "javax.crypto.spec.SecretKeySpec.<init>") to DisplayNames.secret("aes", 16),
            IdentityKeys.secretLowEntropy("aes", 16, "LIBRARY:bouncy-castle", "javax.crypto.spec.SecretKeySpec.<init>") to DisplayNames.secret("aes", 16),
        )
        val types = listOf(AssetType.ALGORITHM, AssetType.ALGORITHM, AssetType.ALGORITHM, AssetType.CERTIFICATE, AssetType.PIN, AssetType.PROTOCOL, AssetType.SECRET_KEY, AssetType.SECRET_KEY)
        val golden = checkNotNull(javaClass.getResourceAsStream("/identity-v1.txt")).bufferedReader(Charsets.UTF_8).readLines()
            .filter { it.isNotBlank() && !it.startsWith("#") }.map { it.split('\t').let { (k, r) -> k to r } }
        assertEquals(golden.size, built.size)
        built.forEachIndexed { i, (key, display) ->
            assertEquals(golden[i].first, key, "key $i")
            assertEquals(golden[i].second, BomRefs.bomRef(types[i], display, key), "bomRef $i")
        }
    }

    @Test
    fun `the same low-entropy secret in two obfuscated builds keeps its identity`() {
        fun props() = SecretKeyProps("AES", SecretValues.fromBytes("1234567890123456".toByteArray()).secret, null, "javax.crypto.spec.SecretKeySpec.<init>", "APP")
        val build1 = TestData.occurrence("classes.dex", "La/b/c;->a()V", componentRef = "comp:unattributed:a-b-c:1111111111111111")
        val build2 = TestData.occurrence("classes.dex", "Lx/y/z;->q()V", componentRef = "comp:unattributed:x-y-z:2222222222222222")
        assertNotEquals(build1.componentRef, build2.componentRef)
        val key1 = IdentityKeys.of(props())
        val key2 = IdentityKeys.of(props())
        assertEquals("secret|aes|16|low-entropy|app|javax.crypto.spec.secretkeyspec.<init>", key1)
        assertEquals(key1, key2)
        assertEquals(BomRefs.bomRef(AssetType.SECRET_KEY, "aes-128", key1), BomRefs.bomRef(AssetType.SECRET_KEY, "aes-128", key2))
    }

    @Test
    fun `identity from typed props equals the field builders`() {
        assertEquals("alg|aes-128-gcm|ae|128|-|gcm|-|-", IdentityKeys.of(TestData.algorithmProps()))
        val pin = PinProps("sha256", "AbC=", listOf("a.example"), "nsc", null, "set1", 2, null)
        assertEquals("pin|sha256|AbC=", IdentityKeys.of(pin))
        val tpl = KeyTemplateProps("k1", 256, "observed", emptyList(), emptyList(), emptyList(), emptyList(), null, null, null, null)
        assertEquals("keydef|k1|aes-128-gcm|ae|128|-|gcm|-|-", IdentityKeys.of(tpl, IdentityKeys.of(TestData.algorithmProps())))
        assertFailsWith<IllegalArgumentException> { IdentityKeys.of(tpl) }
    }
}
