package dev.cbomatic.engine.merge

import dev.cbomatic.api.AlgFlag
import dev.cbomatic.api.AlgorithmProps
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.AssetType
import dev.cbomatic.api.BomRefs
import dev.cbomatic.api.CbomaticInternalException
import dev.cbomatic.api.CertRole
import dev.cbomatic.api.CertificateProps
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.EntropyClass
import dev.cbomatic.api.Hashing
import dev.cbomatic.api.Location
import dev.cbomatic.api.SecretKeyFound
import dev.cbomatic.api.SecretKeyProps
import dev.cbomatic.api.Usage
import dev.cbomatic.engine.attribute.ownerHint
import dev.cbomatic.engine.policy.Fx
import dev.cbomatic.engine.policy.Fx.call
import dev.cbomatic.engine.policy.Fx.lib
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** Identity scheme v1 in the merger (§6.2, A.2): keys, bomRefs, uniqueness, property merging. */
class IdentityMergeTest {
    @Test
    fun `bomRef is type, slug and the first 16 hex of the identity key's SHA-256`() {
        val a = Fx.merge(listOf(call("com.example.app.A", "AES/GCM/NoPadding", params = mapOf("keySize" to "128")))).assets.single()
        assertEquals("alg|aes-128-gcm|ae|128|-|gcm|-|-", a.identityKey)
        assertEquals("alg:aes-128-gcm:${Hashing.h16(a.identityKey)}", a.bomRef)
    }

    @Test
    fun `a bomRef collision after merging is CBM-E000, exit 3`() {
        val e = assertFailsWith<CbomaticInternalException> { BomRefs.requireUnique(listOf("k1" to "alg:x:0", "k2" to "alg:x:0")) }
        assertEquals("CBM-E000" to 3, e.code to e.exitCode)
    }

    @Test
    fun `one certificate seen as APK signer and embedded is one asset with both roles`() {
        val der = Fx.certificate(Fx.rsaKeySpki(2048), cn = "Release")
        val r = Fx.merge(
            listOf(
                Fx.cert(der, CertRole.APK_SIGNER, file = "META-INF/CERT.RSA", analyzer = "signing", hint = "signing"),
                Fx.cert(der, CertRole.EMBEDDED, file = "assets/release.pem"),
            ),
        )
        val cert = r.assets.single { it.type == AssetType.CERTIFICATE }
        assertEquals(listOf(CertRole.APK_SIGNER, CertRole.EMBEDDED), (cert.props as CertificateProps).roles)
        assertEquals(2, cert.occurrences.size)
        assertEquals(1, r.assets.count { it.type == AssetType.KEY }, "one public key for both")
    }

    @Test
    fun `non-identity fields merge conservatively - functions and flags union, lowest iterations`() {
        val r = Fx.merge(
            listOf(
                call("com.example.app.A", "AES/GCM/NoPadding", params = mapOf("functions" to "encrypt")),
                call("com.example.app.B", "AES/GCM/NoPadding", params = mapOf("functions" to "decrypt"), flags = listOf(AlgFlag.CONST_IV)),
                call("com.example.app.C", "PBKDF2WithHmacSHA256", api = "SecretKeyFactory.getInstance", params = mapOf("iterations" to "700000")),
                call("com.example.app.D", "PBKDF2WithHmacSHA256", api = "SecretKeyFactory.getInstance", params = mapOf("iterations" to "1000")),
            ),
        )
        val aes = r.assets.single { it.bomRef.startsWith("alg:aes") }.props as AlgorithmProps
        assertEquals(listOf("decrypt", "encrypt"), aes.functions)
        assertEquals(listOf(AlgFlag.CONST_IV), aes.flags)
        assertEquals(1000, (r.assets.single { it.bomRef.startsWith("alg:pbkdf2") }.props as AlgorithmProps).iterations)
    }

    @Test
    fun `a low-entropy secret is keyed by owner kind, LIBRARY keeps the knowledge name, no hash anywhere`() {
        fun secret(cls: String) = SecretKeyFound(
            Location("classes.dex", "L${cls.replace('.', '/')};->k()V", 1), ownerHint(cls), Usage.CALLED, Confidence.HIGH, "dex", "AES",
            ArgValue.Secret(16, true, EntropyClass.LOW), null, "javax.crypto.spec.SecretKeySpec.<init>",
        )
        val r = Fx.merge(listOf(secret("com.example.app.A"), secret("com.example.app.B"), secret("okhttp3.C"), lib("okhttp", "okhttp3")))
        val secrets = r.assets.filter { it.type == AssetType.SECRET_KEY }
        assertEquals(2, secrets.size, "app keys at one sink merge; the library one is separate")
        assertEquals(setOf("APP", "LIBRARY:okhttp"), secrets.map { (it.props as SecretKeyProps).ownerKind }.toSet())
        assertTrue(secrets.all { it.identityKey.contains("low-entropy") && (it.props as SecretKeyProps).sha256IfHighEntropy == null })
        assertTrue(secrets.all { it.bomRef.startsWith("secret:aes-128-bit-hardcoded-key:") })
    }
}
