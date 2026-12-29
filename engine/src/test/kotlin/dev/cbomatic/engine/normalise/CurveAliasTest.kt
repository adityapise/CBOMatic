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
    fun `P-192 and P-224 aliases, levels and key sizes`() {
        listOf("secp192r1", "prime192v1", "P-192", "1.2.840.10045.3.1.1").forEach { assertEquals(Curves.P192, Curves.of(it), it) }
        listOf("secp224r1", "P-224", "1.3.132.0.33").forEach { assertEquals(Curves.P224, Curves.of(it), it) }
        assertEquals(80 to 112, Curves.P192.classicalLevel to Curves.P224.classicalLevel)
        assertEquals(Norm.identity(one("EC", KPG, mapOf("keySize" to "192"))), Norm.identity(one("EC", KPG, mapOf("curve" to "secp192r1"))))
        assertEquals(192, one("EC", KPG, mapOf("curve" to "secp192r1")).keySize)
    }

    @Test
    fun `the curve decides the size, not a size next to it`() {
        val p = one("EC", KPG, mapOf("curve" to "secp384r1", "keySize" to "256"))
        assertEquals("EC-P-384" to 384, p.registryName to p.keySize)
        val ed = one("EC", KPG, mapOf("curve" to "ed25519", "keySize" to "256", "keySizeSource" to "observed"))
        assertEquals(null to null, ed.keySize to ed.keySizeSource)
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

    @Test
    fun `every NIST curve has one size, from each alias and from initialize`() {
        for ((curve, bits) in listOf(Curves.P192 to 192, Curves.P224 to 224, Curves.P256 to 256, Curves.P384 to 384, Curves.P521 to 521)) {
            assertEquals(bits, curve.bits)
            assertEquals(curve, Curves.forEcKeySize(bits), "$bits")
            for (a in listOf("P$bits", "p-$bits", "NIST P-$bits", "nistp$bits", "secp${bits}r1")) assertEquals(curve, Curves.of(a), a)
            val spec = one("EC", KPG, mapOf("curve" to "secp${bits}r1"))
            assertEquals(Triple("EC-P-$bits", "nist/P-$bits", bits), Triple(spec.registryName, spec.curve, spec.keySize))
            assertEquals(Norm.identity(one("EC", KPG, mapOf("keySize" to "$bits"))), Norm.identity(spec))
        }
    }
}
