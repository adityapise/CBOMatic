package dev.cbomatic.engine.normalise

import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.Hndl
import dev.cbomatic.api.Taxonomy
import kotlin.test.Test
import kotlin.test.assertEquals

/** C18: names given to `KEM`, `KDF` and `AlgorithmParameterGenerator`. */
class PostQuantumApiTest {
    private val kem = "KEM.getInstance"
    private val kdf = "KDF.getInstance"

    @Test
    fun `ML-KEM through the KEM class is ML-KEM, with the parameter set only if named`() {
        val bare = Norm.one("ML-KEM", kem)
        assertEquals(Triple("MLKEM", "kem", Taxonomy.PQC), Triple(bare.base, bare.primitive, bare.taxonomy))
        assertEquals(null to null, bare.paramSet to bare.registryName)
        assertEquals("ML-KEM-768", Norm.one("ML-KEM-768", kem).registryName)
    }

    @Test
    fun `an unknown or runtime name has the primitive of its class`() {
        val dhkem = Norm.one("DHKEM", kem)
        assertEquals(Triple("UNKNOWN", "kem", "DHKEM"), Triple(dhkem.base, dhkem.primitive, dhkem.raw))
        assertEquals("kem" to Hndl.YES, Norm.normaliser.normalise(Norm.use(ArgValue.Runtime, kem)).single().let { it.primitive to it.hndl })
        assertEquals("kdf", Norm.one("NewKdf", kdf).primitive)
        assertEquals("HKDF-SHA-256", Norm.one("HKDF-SHA256", kdf).registryName)
    }

    @Test
    fun `a parameter generator names the algorithm the parameters are for`() {
        val dh = Norm.one("DH", "AlgorithmParameterGenerator.getInstance")
        assertEquals("DH" to Taxonomy.FFDH, dh.base to dh.taxonomy)
        assertEquals(emptyList(), dh.functions)
    }
}
