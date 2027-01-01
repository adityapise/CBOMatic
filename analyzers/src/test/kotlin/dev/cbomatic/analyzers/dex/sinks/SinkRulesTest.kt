package dev.cbomatic.analyzers.dex.sinks

import dev.cbomatic.analyzers.dex.sinks.Ir.Companion.S
import dev.cbomatic.analyzers.dex.sinks.SinkTable.CERT_FACTORY
import dev.cbomatic.analyzers.dex.sinks.SinkTable.CIPHER
import dev.cbomatic.analyzers.dex.sinks.SinkTable.DIGEST
import dev.cbomatic.analyzers.dex.sinks.SinkTable.GCM_SPEC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.GET_INSTANCE
import dev.cbomatic.analyzers.dex.sinks.SinkTable.IV_SPEC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.KEYGEN
import dev.cbomatic.analyzers.dex.sinks.SinkTable.KEYSTORE
import dev.cbomatic.analyzers.dex.sinks.SinkTable.KEY_FACTORY
import dev.cbomatic.analyzers.dex.sinks.SinkTable.KGPS_BUILDER
import dev.cbomatic.analyzers.dex.sinks.SinkTable.PBE_SPEC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.SECRET_KEY_SPEC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.SECURE_RANDOM
import dev.cbomatic.analyzers.dex.sinks.SinkTable.SKF
import dev.cbomatic.analyzers.dex.sinks.SinkTable.SSL_CONTEXT
import dev.cbomatic.analyzers.dex.sinks.SinkTable.SSL_SOCKET
import dev.cbomatic.analyzers.dex.sinks.SinkTable.TINK_TEMPLATES
import dev.cbomatic.analyzers.dex.sinks.SinkTable.X509_SPEC
import dev.cbomatic.analyzers.dex.sinks.SinkTable.simpleName
import dev.cbomatic.api.AlgFlag
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.EntropyClass
import dev.cbomatic.api.KeyTemplateFound
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.ProtocolConfigFound
import dev.cbomatic.api.Purpose
import dev.cbomatic.api.SecretKeyFound
import dev.cbomatic.api.Usage
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** One test per §5.1.4 row: fake CallSite IR in, expected RawFinding out. */
class SinkRulesTest {
    @Test
    fun `row 1 - every getInstance type gives an AlgorithmUse with algorithm and provider`() {
        for (t in GET_INSTANCE) {
            val ir = Ir()
            ir.static(t, "getInstance", "($S$S)$t", ir.c("X-ALG"), ir.c("AndroidKeyStore"))
            val f = ir.alg()
            assertEquals("${simpleName(t)}.getInstance", f.sinkApi)
            assertEquals(ir.c("X-ALG") to ir.c("AndroidKeyStore"), f.rawAlgorithm to f.provider)
            assertEquals(Usage.CALLED to Confidence.HIGH, f.usage to f.confidence)
            assertEquals(OwnerHint.CodePackage("com.bank.Crypto"), f.componentHint)
        }
        val ir = Ir()
        ir.static(CIPHER, "getInstance", "($S)$CIPHER", ir.rt)
        assertEquals(Confidence.LOW, ir.alg().confidence, "runtime algorithm")
        val p = Ir()
        p.static(CIPHER, "getInstance", "(${S}Ljava/security/Provider;)$CIPHER", p.c("AES/GCM/NoPadding"), p.rt)
        assertEquals(ArgValue.Runtime, p.alg().provider, "a Provider object")
    }

    @Test
    fun `row 2 - KeyGenParameterSpec Builder chain gives a key template`() {
        val ir = Ir()
        val b = ir.new(KGPS_BUILDER, "(${S}I)V", ir.c("login-key"), ir.c("12"))
        val b2 = ir.call(b, KGPS_BUILDER, "setDigests", "([$S)$KGPS_BUILDER", ir.c("SHA-512\nSHA-256"))
        ir.call(b2, KGPS_BUILDER, "setIsStrongBoxBacked", "(Z)$KGPS_BUILDER", ir.c("true"))
        ir.call(b, KGPS_BUILDER, "setUserAuthenticationRequired", "(Z)$KGPS_BUILDER", ir.c("true"))
        ir.call(b, KGPS_BUILDER, "setAttestationChallenge", "([B)$KGPS_BUILDER", ir.rt)
        val spec = ir.call(b, KGPS_BUILDER, "build", "()Landroid/security/keystore/KeyGenParameterSpec;")
        val g = ir.static(SinkTable.KPG, "getInstance", "($S$S)${SinkTable.KPG}", ir.c("EC"), ir.c("AndroidKeyStore"))
        ir.call(g, SinkTable.KPG, "initialize", "(Ljava/security/spec/AlgorithmParameterSpec;)V", ir.rt, origins = listOf(spec))
        val t = ir.run().filterIsInstance<KeyTemplateFound>().single()
        assertEquals("login-key" to "EC", t.alias to t.algorithm)
        assertEquals(listOf("SIGN", "VERIFY"), t.props.purposes)
        assertEquals(listOf("SHA-256", "SHA-512"), t.props.digests)
        assertEquals(Triple(true, true, true), Triple(t.props.strongBox, t.props.userAuthRequired, t.props.attestation))
        assertEquals(256 to "default", t.props.size to t.props.sizeSource)
        assertNull(t.props.unlockedDeviceRequired)
    }

    @Test
    fun `row 3 - SecretKeySpec with a constant key gives only the key's shape`() {
        val ir = Ir()
        ir.new(SECRET_KEY_SPEC, "([B$S)V", ir.c("000102030405060708090a0b0c0d0e0f"), ir.c("AES"))
        val f = ir.run().single() as SecretKeyFound
        assertEquals(Triple("AES", 16, EntropyClass.LOW), Triple(f.algorithm, f.secret.length, f.secret.entropy))
        assertNull(f.sha256IfHighEntropy, "a sequential key is low-entropy: no hash")
        val r = Ir()
        r.new(SECRET_KEY_SPEC, "([B$S)V", r.rt, r.c("HmacSHA256"))
        assertEquals("SecretKeySpec" to r.c("HmacSHA256"), r.alg().let { it.sinkApi to it.rawAlgorithm })
    }

    @Test
    fun `row 4 - IV and GCM specs attach to Cipher init with tag length and constant-IV flags`() {
        val ir = Ir()
        val key = ir.new(SECRET_KEY_SPEC, "([B$S)V", ir.c("aabb"), ir.c("AES"))
        val gcm = ir.new(GCM_SPEC, "(I[B)V", ir.c("96"), ir.c("aabb"))
        val c = ir.static(CIPHER, "getInstance", "($S)$CIPHER", ir.c("AES/GCM/NoPadding"))
        ir.call(c, CIPHER, "init", "(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V", ir.c("1"), ir.rt, ir.rt, origins = listOf(null, key, gcm))
        val f = ir.run().filter { it !is SecretKeyFound }.single() as dev.cbomatic.api.AlgorithmUse
        assertEquals(ir.c("96"), f.params["tagLen"])
        assertEquals(ir.c("encrypt"), f.params["functions"])
        assertEquals(listOf(AlgFlag.CONST_IV, AlgFlag.IV_EQUALS_KEY), f.flags)
        val alone = Ir()
        alone.new(GCM_SPEC, "(I[B)V", alone.c("128"), alone.rt)
        alone.new(IV_SPEC, "([B)V", alone.c("00000000000000000000000000000000"))
        val g = alone.alg()
        assertEquals("GCMParameterSpec" to alone.c("128"), g.sinkApi to g.params["tagLen"])
    }

    @Test
    fun `row 5 - PBEKeySpec flows into SecretKeyFactory with iterations, salt and a password shape`() {
        val ir = Ir()
        val spec = ir.new(PBE_SPEC, "([C[BII)V", ir.c("hunter2"), ir.c("0102"), ir.c("1000"), ir.c("256"))
        val f = ir.static(SKF, "getInstance", "($S)$SKF", ir.c("PBKDF2WithHmacSHA1"))
        ir.call(f, SKF, "generateSecret", "(Ljava/security/spec/KeySpec;)Ljavax/crypto/SecretKey;", ir.rt, origins = listOf(spec))
        val a = ir.alg()
        assertEquals(ir.c("PBKDF2WithHmacSHA1") to ir.c("1000"), a.rawAlgorithm to a.params["iterations"])
        assertEquals(ArgValue.Secret(7, true, EntropyClass.LOW), a.params["password"])
        assertEquals(ir.c("true"), a.params["saltConstant"])
        assertEquals(listOf(AlgFlag.KDF_INPUT_CONST), a.flags)
    }

    @Test
    fun `row 6 - SecureRandom getInstance, constant seed and seeded constructor`() {
        val ir = Ir()
        val r = ir.static(SECURE_RANDOM, "getInstance", "($S)$SECURE_RANDOM", ir.c("SHA1PRNG"))
        ir.call(r, SECURE_RANDOM, "setSeed", "([B)V", ir.c("01020304"))
        val a = ir.alg()
        assertEquals(listOf(AlgFlag.CONST_SEED), a.flags)
        assertEquals(ArgValue.Secret(4, false, EntropyClass.LOW), a.params["seed"])
        val n = Ir()
        n.new(SECURE_RANDOM, "([B)V", n.c("ffff"))
        assertEquals("SecureRandom.<init>" to listOf(AlgFlag.CONST_SEED), n.alg().let { it.sinkApi to it.flags })
        // The constructor takes no algorithm: the platform default, not "runtime" (zoo case 035, FIX04).
        assertEquals(n.c("platform-default"), n.alg().rawAlgorithm)
    }

    @Test
    fun `row 7 - KeyStore load with a constant password records only that one exists`() {
        val ir = Ir()
        val ks = ir.static(KEYSTORE, "getInstance", "($S)$KEYSTORE", ir.c("BKS"))
        ir.call(ks, KEYSTORE, "load", "(Ljava/io/InputStream;[C)V", ir.rt, ir.c("changeit"))
        assertEquals(ArgValue.Secret(8, true, EntropyClass.LOW), ir.alg().params["password"])
    }

    @Test
    fun `row 8 - SSLContext and protocol or suite setters give TLS configurations`() {
        val ir = Ir()
        ir.static(SSL_CONTEXT, "getInstance", "($S)$SSL_CONTEXT", ir.c("TLSv1.1"))
        ir.call(null, SSL_SOCKET, "setEnabledProtocols", "([$S)V", ir.c("TLSv1\nTLSv1.1"))
        ir.call(null, SSL_SOCKET, "setEnabledCipherSuites", "([$S)V", ir.rt)
        val f = ir.run().filterIsInstance<ProtocolConfigFound>()
        assertEquals(listOf("TLSv1.1", null, null), f.map { it.sslContextName })
        assertEquals(listOf(null, listOf("TLSv1", "TLSv1.1"), null), f.map { it.versions })
        assertEquals(listOf("runtime"), f[2].cipherSuites)
    }

    @Test
    fun `row 9 - key specs and certificates are material flows`() {
        val ir = Ir()
        val x = ir.new(X509_SPEC, "([B)V", ir.c("3059"))
        val kf = ir.static(KEY_FACTORY, "getInstance", "($S)$KEY_FACTORY", ir.c("EC"))
        ir.call(kf, KEY_FACTORY, "generatePublic", "(Ljava/security/spec/KeySpec;)Ljava/security/PublicKey;", ir.rt, origins = listOf(x))
        assertEquals(ir.c("3059"), ir.alg().params["material"])
        val p8 = Ir()
        p8.new(SinkTable.PKCS8_SPEC, "([B)V", p8.c("308204"))
        assertEquals(ArgValue.Secret(3, false, EntropyClass.LOW), p8.alg().params["material"])
        val cert = Ir()
        val cf = cert.static(CERT_FACTORY, "getInstance", "($S)$CERT_FACTORY", cert.c("X.509"))
        val input = cert.new(SinkTable.BYTE_INPUT, "([B)V", cert.c("3082"))
        cert.call(cf, CERT_FACTORY, "generateCertificate", "(Ljava/io/InputStream;)Ljava/security/cert/Certificate;", cert.rt, origins = listOf(input))
        val c = cert.alg()
        assertEquals(Triple("CertificateFactory.generateCertificate", cert.c("X.509"), cert.c("3082")), Triple(c.sinkApi, c.rawAlgorithm, c.params["material"]))
        assertEquals(Confidence.HIGH, c.confidence)
    }

    @Test
    fun `row 10 - Tink key templates`() {
        val ir = Ir()
        ir.static(TINK_TEMPLATES, "get", "($S)Lcom/google/crypto/tink/KeyTemplate;", ir.c("AES256_GCM"))
        assertEquals("Tink.KeyTemplates.get" to ir.c("AES256_GCM"), ir.alg().let { it.sinkApi to it.rawAlgorithm })
    }

    @Test
    fun `row 11 - a digest that becomes a SecretKeySpec key is a KDF`() {
        val ir = Ir()
        val md = ir.static(DIGEST, "getInstance", "($S)$DIGEST", ir.c("MD5"))
        val d = ir.call(md, DIGEST, "digest", "([B)[B", ir.c("70617373"))
        ir.new(SECRET_KEY_SPEC, "([B$S)V", ir.rt, ir.c("AES"), origins = listOf(d, null))
        val f = ir.run().filterIsInstance<dev.cbomatic.api.AlgorithmUse>().first { it.sinkApi == "MessageDigest.getInstance" }
        assertEquals(Purpose.KEY_DERIVATION, f.purpose)
        assertEquals(listOf(AlgFlag.KDF_INPUT_CONST), f.flags)
        assertTrue(f.params["input"] is ArgValue.Secret)
        val plain = Ir()
        val m2 = plain.static(DIGEST, "getInstance", "($S)$DIGEST", plain.c("SHA-256"))
        plain.call(m2, DIGEST, "digest", "([B)[B", plain.c("70617373"))
        assertEquals(Purpose.UNKNOWN, plain.alg().purpose, "a plain digest is not a KDF")
        assertNull(plain.alg().params["input"])
    }

    @Test
    fun `KeyGenerator init with a size and generateKey`() {
        val ir = Ir()
        val g = ir.static(KEYGEN, "getInstance", "($S)$KEYGEN", ir.c("AES"))
        ir.call(g, KEYGEN, "init", "(I)V", ir.c("128"))
        ir.call(g, KEYGEN, "generateKey", "()Ljavax/crypto/SecretKey;")
        assertEquals(ir.c("128") to ir.c("keygen"), ir.alg().let { it.params["keySize"] to it.params["functions"] })
    }
}
