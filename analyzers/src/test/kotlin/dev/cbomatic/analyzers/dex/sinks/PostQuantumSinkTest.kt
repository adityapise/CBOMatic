package dev.cbomatic.analyzers.dex.sinks

import dev.cbomatic.analyzers.dex.ConstantTracker
import dev.cbomatic.analyzers.dex.sinks.Ir.Companion.S
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.ProtocolConfigFound
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** C18: the standard Java classes of post-quantum key exchange: `KEM`, `KDF`, parameter generators, named TLS groups. */
class PostQuantumSinkTest {
    private val kem = "Ljavax/crypto/KEM;"
    private val encapsulator = "Ljavax/crypto/KEM\$Encapsulator;"
    private val decapsulator = "Ljavax/crypto/KEM\$Decapsulator;"
    private val kdf = "Ljavax/crypto/KDF;"
    private val apg = "Ljava/security/AlgorithmParameterGenerator;"
    private val params = "Ljavax/net/ssl/SSLParameters;"
    private val kdfParams = "Ljavax/crypto/KDFParameters;"

    private fun Ir.getKem(algorithm: ArgValue) = static(kem, "getInstance", "($S)$kem", algorithm)

    @Test
    fun `KEM getInstance alone gives the algorithm and no function`() {
        val ir = Ir()
        ir.getKem(ir.c("ML-KEM"))
        val f = ir.alg()
        assertEquals("KEM.getInstance" to ir.c("ML-KEM"), f.sinkApi to f.rawAlgorithm)
        assertNull(f.provider)
        assertNull(f.params["functions"])
    }

    @Test
    fun `a KEM encapsulator or decapsulator that is used gives the function, with the provider`() {
        val ir = Ir()
        val k = ir.static(kem, "getInstance", "($S$S)$kem", ir.c("ML-KEM-768"), ir.c("SunJCE"))
        val e = ir.call(k, kem, "newEncapsulator", "(Ljava/security/PublicKey;)$encapsulator", ir.rt)
        ir.call(e, encapsulator, "encapsulate", "()Ljavax/crypto/KEM\$Encapsulated;")
        val f = ir.alg()
        assertEquals(ir.c("SunJCE"), f.provider)
        assertEquals(ir.c("encapsulate"), f.params["functions"])

        val d = Ir()
        val k2 = d.getKem(d.c("ML-KEM"))
        val dec = d.call(k2, kem, "newDecapsulator", "(Ljava/security/PrivateKey;)$decapsulator", d.rt)
        d.call(dec, decapsulator, "decapsulate", "([B)Ljavax/crypto/SecretKey;", d.rt)
        assertEquals(d.c("decapsulate"), d.alg().params["functions"])

        // An encapsulator that is handed on: what is done with it is not seen.
        val h = Ir()
        h.call(h.getKem(h.c("ML-KEM")), kem, "newEncapsulator", "(Ljava/security/PublicKey;)$encapsulator", h.rt)
        assertNull(h.alg().params["functions"])
    }

    @Test
    fun `a KEM name that is only known at run time stays runtime`() {
        val ir = Ir()
        ir.getKem(ir.rt)
        assertEquals(ArgValue.Runtime, ir.alg().rawAlgorithm)
    }

    @Test
    fun `KDF getInstance - the provider is the String or Provider argument, never the parameters`() {
        fun provider(descriptor: String, vararg more: String): ArgValue? {
            val ir = Ir()
            val args = listOf(ir.c("HKDF-SHA256")) + more.map { if (it == "rt") ir.rt else ir.c(it) }
            ir.static(kdf, "getInstance", "($descriptor)$kdf", *args.toTypedArray())
            val f = ir.alg()
            assertEquals("KDF.getInstance", f.sinkApi)
            return f.provider
        }
        assertNull(provider(S))
        assertEquals(ArgValue.Const("SunJCE"), provider("$S$S", "SunJCE"))
        assertNull(provider("$S$kdfParams", "rt"))
        assertEquals(ArgValue.Const("SunJCE"), provider("$S$kdfParams$S", "rt", "SunJCE"))
        assertEquals(ArgValue.Runtime, provider("$S${kdfParams}Ljava/security/Provider;", "rt", "rt"))
    }

    @Test
    fun `a KDF that derives gives keyderive`() {
        for (call in listOf("deriveKey", "deriveData")) {
            val ir = Ir()
            val k = ir.static(kdf, "getInstance", "($S)$kdf", ir.c("HKDF-SHA256"))
            ir.call(k, kdf, call, "(${if (call == "deriveKey") S else ""}Ljava/security/spec/AlgorithmParameterSpec;)[B", *Array(if (call == "deriveKey") 2 else 1) { ir.rt })
            assertEquals(ir.c("keyderive"), ir.alg().params["functions"], call)
        }
    }

    @Test
    fun `AlgorithmParameterGenerator getInstance gives the algorithm`() {
        val ir = Ir()
        ir.static(apg, "getInstance", "($S)$apg", ir.c("DH"))
        val f: AlgorithmUse = ir.alg()
        assertEquals("AlgorithmParameterGenerator.getInstance" to ir.c("DH"), f.sinkApi to f.rawAlgorithm)
    }

    private fun groups(value: (Ir) -> ArgValue): List<ProtocolConfigFound> {
        val ir = Ir()
        ir.call(null, params, "setNamedGroups", "([$S)V", value(ir))
        return ir.run().filterIsInstance<ProtocolConfigFound>()
    }

    @Test
    fun `setNamedGroups lists the groups under their IANA names, unknown ones as written`() {
        val f = groups { it.c("x25519mlkem768\nX25519\nSECP256R1\nX25519Kyber768Draft00\nmy group") }.single()
        assertEquals(listOf("X25519MLKEM768", "x25519", "secp256r1", "X25519Kyber768Draft00", "my group"), f.tlsGroups)
        assertNull(f.versions)
        assertNull(f.cipherSuites)
        assertEquals(listOf("SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768", "ffdhe2048"),
            groups { it.c("secp256r1mlkem768\nSECP384R1MLKEM1024\nmlkem768\nFFDHE2048") }.single().tlsGroups)
    }

    @Test
    fun `setNamedGroups with a list only known at run time says runtime`() {
        assertEquals(listOf("runtime"), groups { it.rt }.single().tlsGroups)
    }

    @Test
    fun `setNamedGroups with no group in the list sets nothing`() {
        assertTrue(groups { it.c("") }.isEmpty())
    }

    @Test
    fun `setNamedGroups spells the newer ML-KEM hybrids as the registry does`() {
        val names = listOf("SecP256r1MLKEM512", "MLKEM512X25519", "curveSM2MLKEM768", "MLKEM1024X448", "SecP384r1MLKEM768")
        assertEquals(names, groups { it.c(names.joinToString("\n") { n -> n.lowercase() }) }.single().tlsGroups)
    }

    @Test
    fun `setNamedGroups with a blank name names no group`() {
        assertTrue(groups { it.c(" ") }.isEmpty())
        assertEquals(listOf("x25519"), groups { it.c(" \nx25519\n\t") }.single().tlsGroups)
    }

    @Test
    fun `setNamedGroups of null goes back to the default and sets nothing`() {
        val ir = Ir()
        ir.call(null, params, "setNamedGroups", "([$S)V", ir.rt)
        ir.sites[0] = ir.sites[0].copy(argSources = listOf(null, ConstantTracker.NULL_REF))
        assertTrue(ir.run().isEmpty(), ir.run().toString())
    }
}
