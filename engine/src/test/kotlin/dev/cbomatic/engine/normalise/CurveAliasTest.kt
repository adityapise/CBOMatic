package dev.cbomatic.engine.normalise

import dev.cbomatic.engine.normalise.Norm.KEY_AGREEMENT
import dev.cbomatic.engine.normalise.Norm.KPG
import dev.cbomatic.engine.normalise.Norm.SIGNATURE
import dev.cbomatic.engine.normalise.Norm.one
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/** Curve aliases (A.14, §5.2): one spelling per name, the same identity key from every alias. */
class CurveAliasTest {

    @Test
    fun `P-256 aliases map to one curve`() {
        for (a in listOf("secp256r1", "prime256v1", "P-256", "p256", "NIST P-256", "1.2.840.10045.3.1.7")) {
            assertEquals(Curves.P256, Curves.of(a), a)
        }
    }

    @Test
    fun `P-384, P-521, secp256k1, Curve25519 and Curve448 aliases`() {
        listOf("secp384r1", "P-384", "1.3.132.0.34").forEach { assertEquals("nist/P-384", Curves.of(it)?.registry, it) }
        listOf("secp521r1", "P-521", "1.3.132.0.35").forEach { assertEquals("nist/P-521", Curves.of(it)?.registry, it) }
        listOf("secp256k1", "1.3.132.0.10").forEach { assertEquals("secg/secp256k1", Curves.of(it)?.registry, it) }
        listOf("X25519", "Curve25519", "Ed25519").forEach { assertEquals("other/Curve25519", Curves.of(it)?.registry, it) }
        listOf("X448", "Curve448", "Ed448").forEach { assertEquals("other/Curve448", Curves.of(it)?.registry, it) }
        assertNull(Curves.of("brainpoolP256r1"))
    }

    @Test
    fun `same algorithm from two spellings has an identical identity key`() {
        val a = one("EC", KPG, mapOf("curve" to "secp256r1"))
        val b = one("EC", KPG, mapOf("curve" to "P-256"))
        val c = one("EC", KPG, mapOf("curve" to "prime256v1"))
        val d = one("EC", KPG, mapOf("keySize" to "256"))
        assertEquals("nist/P-256", a.curve)
        assertEquals("EC-P-256", a.registryName)
        assertEquals(Norm.identity(a), Norm.identity(b))
        assertEquals(Norm.identity(a), Norm.identity(c))
        assertEquals(Norm.identity(a), Norm.identity(d), "initialize(256) picks P-256")
    }

    @Test
    fun `curve reaches signature and key agreement names`() {
        val ecdsa = one("SHA384withECDSA", SIGNATURE, mapOf("curve" to "secp384r1"))
        assertEquals("ECDSA-P-384-SHA-384", ecdsa.registryName)
        assertEquals("nist/P-384", ecdsa.curve)
        assertEquals("ECDH-P-256", one("ECDH", KEY_AGREEMENT, mapOf("curve" to "prime256v1")).registryName)
        val xdh = one("XDH", KEY_AGREEMENT, mapOf("curve" to "X25519"))
        assertEquals(Norm.identity(one("X25519", KEY_AGREEMENT)), Norm.identity(xdh), "XDH on Curve25519 = X25519")
    }

    @Test
    fun `unknown curve is omitted and kept as a property`() {
        val p = one("EC", KPG, mapOf("curve" to "brainpoolP256r1"))
        assertNull(p.curve)
        assertEquals("brainpoolP256r1", p.properties[Normaliser.RAW_CURVE])
        assertEquals("EC", p.registryName)
    }
}
