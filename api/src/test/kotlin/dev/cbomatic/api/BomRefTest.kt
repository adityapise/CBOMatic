package dev.cbomatic.api

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class BomRefTest {
    private val format = Regex("^(alg|cert|key|secret|keydef|pin|proto):[a-z0-9]+(-[a-z0-9]+)*:[0-9a-f]{16}$")

    @Test
    fun `bomRef is type, slug and the first 16 hex of the key hash`() {
        val ref = BomRefs.bomRef(AssetType.ALGORITHM, "AES-128-GCM", "alg|aes-128-gcm|ae|128|-|gcm|-|-")
        assertEquals("alg:aes-128-gcm:915ff7ffd8bfc486", ref)
        assertTrue(format.matches(ref))
    }

    @Test
    fun `every asset type has its prefix and matches the format`() {
        AssetType.entries.forEach { type -> assertTrue(format.matches(BomRefs.bomRef(type, "Name 1", "k|$type")), type.name) }
        assertEquals(listOf("alg", "cert", "key", "secret", "keydef", "pin", "proto"), AssetType.entries.map(BomRefs::prefix))
    }

    @Test
    fun `an empty display name falls back to the type`() {
        assertEquals("keydef:keydef:" + Hashing.h16("keydef|anon"), BomRefs.bomRef(AssetType.KEY_TEMPLATE, "***", "keydef|anon"))
    }

    @Test
    fun `display names follow the A_2 table`() {
        assertEquals("CN=x", DisplayNames.certificate("CN=x", listOf(CertRole.APK_SIGNER)))
        assertEquals("apk-upload-signer", DisplayNames.certificate(null, listOf(CertRole.UPLOAD_KEY)))
        assertEquals("cert", DisplayNames.certificate(null, listOf(CertRole.EMBEDDED)))
        assertEquals("RSA-2048-public-key", DisplayNames.key("RSA", 2048))
        assertEquals("EC-public-key", DisplayNames.key("EC", null))
        assertEquals("AES-256-bit-hardcoded-key", DisplayNames.secret("AES", 32))
        assertEquals("anon", DisplayNames.keyTemplate(null))
        assertEquals("tls-bundled:conscrypt@2.5.2", DisplayNames.protocol("bundled:conscrypt@2.5.2"))
    }

    @Test
    fun `component, subject and file refs`() {
        assertEquals("comp:library:bouncy-castle:80ac8a35fa207f12", BomRefs.componentRef(ComponentKind.LIBRARY, "Bouncy Castle", "1.78"))
        assertEquals("subject:com-example-bank:5bfecb31336fb778", BomRefs.subjectRef("com.example.bank", "bank.apk", "5BFECB31336FB778ea02b0f23731c4d2"))
        assertEquals("subject:bank-apk:5bfecb31336fb778", BomRefs.subjectRef(null, "bank.apk", "5bfecb31336fb778ea02"))
        assertEquals("file:lib-arm64-v8a-libssl-so:e534c4448fe852ae", BomRefs.fileRef("lib/arm64-v8a/libssl.so"))
    }

    @Test
    fun `unique bomRefs pass, the same key twice is not a collision`() {
        BomRefs.requireUnique(listOf("k1" to "alg:a:1", "k2" to "alg:b:2", "k1" to "alg:a:1"))
    }

    @Test
    fun `two different keys with one bomRef is CBM-E000, exit 3`() {
        val e = assertFailsWith<CbomaticInternalException> { BomRefs.requireUnique(listOf("k1" to "alg:a:1", "k2" to "alg:a:1")) }
        assertEquals("CBM-E000", e.code)
        assertEquals(3, e.exitCode)
    }
}
