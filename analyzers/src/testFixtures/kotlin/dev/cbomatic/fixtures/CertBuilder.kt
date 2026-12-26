package dev.cbomatic.fixtures

import java.io.OutputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.interfaces.RSAPublicKey as JcaRsaPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.Date
import java.util.Random
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.DERUTF8String
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.pkcs.RSAPublicKey
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.X500NameBuilder
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.cert.X509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec
import org.bouncycastle.operator.ContentSigner
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

/**
 * Test certificates through Bouncy Castle (A.18 `CertBuilder`): real key pairs for apksig signing, and hostile
 * public keys that cannot be generated (64k-bit RSA modulus, explicit-parameter EC) inside otherwise valid
 * certificates. Deterministic serials; keys come from a seeded SHA1PRNG so test runs repeat.
 */
object CertBuilder {
    private val random: SecureRandom = SecureRandom.getInstance("SHA1PRNG").apply { setSeed(13L) }
    private val BC = BouncyCastleProvider()
    private val NOT_BEFORE = Date(946_684_800_000L) // 2000-01-01
    private val NOT_AFTER = Date(4_102_444_800_000L) // 2100-01-01

    fun rsa(bits: Int = 2048): KeyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(bits, random) }.generateKeyPair()

    fun ec(curve: String = "secp256r1"): KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(curve), random) }.generateKeyPair()

    /** PEM armour with 64-character lines. */
    fun pem(label: String, der: ByteArray): String =
        "-----BEGIN $label-----\n" + Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(der) + "\n-----END $label-----\n"

    /** [n] RSA-1024 SPKIs with random moduli (no private keys exist): many distinct key assets for few bytes. */
    fun rsaSpkis(n: Int, seed: Long): Sequence<ByteArray> {
        val r = Random(seed)
        val alg = AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, DERNull.INSTANCE)
        val e = BigInteger.valueOf(65_537)
        return generateSequence { SubjectPublicKeyInfo(alg, RSAPublicKey(BigInteger(1024, r).setBit(1023).setBit(0), e)).encoded }.take(n)
    }

    fun dsa(bits: Int = 2048): KeyPair = KeyPairGenerator.getInstance("DSA").apply { initialize(bits, random) }.generateKeyPair()

    /** Self-signed certificate for [kp]; [sigAlg] must fit the key (`SHA256withRSA`, `SHA256withECDSA`, `SHA256withDSA`). */
    fun selfSigned(
        kp: KeyPair,
        subject: String = "CN=Test Signer, O=Example",
        sigAlg: String = defaultSigAlg(kp),
        notBefore: Date = NOT_BEFORE,
        notAfter: Date = NOT_AFTER,
    ): ByteArray = cert(SubjectPublicKeyInfo.getInstance(kp.public.encoded), subject, kp.private, sigAlg, notBefore, notAfter)

    /** A certificate carrying [spki] (any bytes), signed by [signer]: the public key need not be real. */
    fun cert(
        spki: SubjectPublicKeyInfo,
        subject: String,
        signer: PrivateKey,
        sigAlg: String,
        notBefore: Date = NOT_BEFORE,
        notAfter: Date = NOT_AFTER,
    ): ByteArray {
        val name = X500Name(subject)
        val b = X509v3CertificateBuilder(name, BigInteger.valueOf(subject.hashCode().toLong() and 0xffffffL), notBefore, notAfter, name, spki)
        return b.build(JcaContentSignerBuilder(sigAlg).build(signer)).encoded
    }

    /** Self-signed certificate with the subject `CN=`[cn]; [cn] is not parsed, so it can hold any character (T09). */
    fun withCommonName(kp: KeyPair, cn: String): ByteArray {
        val name = X500NameBuilder(BCStyle.INSTANCE).addRDN(BCStyle.CN, DERUTF8String(cn)).build()
        val b = X509v3CertificateBuilder(name, BigInteger.ONE, NOT_BEFORE, NOT_AFTER, name, SubjectPublicKeyInfo.getInstance(kp.public.encoded))
        return b.build(JcaContentSignerBuilder(defaultSigAlg(kp)).build(kp.private)).encoded
    }

    /** A certificate whose subject and issuer CN hold a byte that is not UTF-8 (the signature does not match). */
    fun badUtf8Name(kp: KeyPair): ByteArray = replaceAll(withCommonName(kp, "Bad?Name"), "Bad?Name", 3, 0x92.toByte())

    /** A certificate whose notAfter is a GeneralizedTime that is no date (the signature does not match). */
    fun badTime(kp: KeyPair): ByteArray = replaceAll(selfSigned(kp), "21000101000000Z", 8, 'x'.code.toByte())

    /** A certificate whose signature algorithm OID has [arcs] arcs `.1` after `1.3`, one byte each; its signature is empty. */
    fun longSignatureOid(kp: KeyPair, arcs: Int = 4000): ByteArray {
        val name = X500Name("CN=Long OID")
        val b = X509v3CertificateBuilder(name, BigInteger.ONE, NOT_BEFORE, NOT_AFTER, name, SubjectPublicKeyInfo.getInstance(kp.public.encoded))
        return b.build(object : ContentSigner {
            override fun getAlgorithmIdentifier() = AlgorithmIdentifier(ASN1ObjectIdentifier("1.3" + ".1".repeat(arcs)))

            override fun getOutputStream(): OutputStream = OutputStream.nullOutputStream()

            override fun getSignature() = ByteArray(0)
        }).encoded
    }

    /** [der] with byte [at] of every occurrence of [text] set to [value]. */
    private fun replaceAll(der: ByteArray, text: String, at: Int, value: Byte): ByteArray {
        val hits = (0..der.size - text.length).filter { String(der, it, text.length, Charsets.ISO_8859_1) == text }
        check(hits.isNotEmpty()) { "the certificate does not contain $text" }
        return der.copyOf().also { b -> hits.forEach { b[it + at] = value } }
    }

    /** ML-DSA-65 key pair (Bouncy Castle provider; FIPS 204). */
    fun mlDsa65(): KeyPair = KeyPairGenerator.getInstance("ML-DSA-65", BC).apply { initialize(MLDSAParameterSpec.ml_dsa_65, random) }.generateKeyPair()

    /** Self-signed ML-DSA-65 certificate. */
    fun mlDsaSelfSigned(kp: KeyPair, subject: String = "CN=PQC Signer"): ByteArray {
        val name = X500Name(subject)
        val b = X509v3CertificateBuilder(name, BigInteger.ONE, NOT_BEFORE, NOT_AFTER, name, SubjectPublicKeyInfo.getInstance(kp.public.encoded))
        return b.build(JcaContentSignerBuilder("ML-DSA-65").setProvider(BC).build(kp.private)).encoded
    }

    /** RSA certificate with [n] private (non-critical) extensions. */
    fun withExtensions(kp: KeyPair, n: Int): ByteArray {
        val name = X500Name("CN=Many Extensions")
        val b = X509v3CertificateBuilder(name, BigInteger.TWO, NOT_BEFORE, NOT_AFTER, name, SubjectPublicKeyInfo.getInstance(kp.public.encoded))
        repeat(n) { i -> b.addExtension(Extension(ASN1ObjectIdentifier("1.3.6.1.4.1.99999.$i"), false, DEROctetString(byteArrayOf(1)))) }
        return b.build(JcaContentSignerBuilder("SHA256withRSA").build(kp.private)).encoded
    }

    /** RSA certificate padded with one private extension of [bytes] bytes (for the 64 KB size limit). */
    fun withLargeExtension(kp: KeyPair, bytes: Int): ByteArray {
        val name = X500Name("CN=Large Certificate")
        val b = X509v3CertificateBuilder(name, BigInteger.TEN, NOT_BEFORE, NOT_AFTER, name, SubjectPublicKeyInfo.getInstance(kp.public.encoded))
        b.addExtension(Extension(ASN1ObjectIdentifier("1.3.6.1.4.1.99999.1"), false, DEROctetString(ByteArray(bytes) { (it % 251).toByte() })))
        return b.build(JcaContentSignerBuilder("SHA256withRSA").build(kp.private)).encoded
    }

    /** SPKI with an RSA modulus of [bits] bits (random odd number; no private key exists). */
    fun hugeRsaSpki(bits: Int = 65_536): SubjectPublicKeyInfo {
        val n = BigInteger(bits, random).setBit(bits - 1).setBit(0)
        return SubjectPublicKeyInfo(AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, DERNull.INSTANCE), RSAPublicKey(n, BigInteger.valueOf(65_537)))
    }

    /** SPKI of a P-256 public key whose parameters are written out explicitly instead of the curve OID. */
    fun explicitEcSpki(): SubjectPublicKeyInfo {
        val named = SubjectPublicKeyInfo.getInstance(ec().public.encoded)
        val params = checkNotNull(ECNamedCurveTable.getByName("secp256r1"))
        return SubjectPublicKeyInfo(AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, params), named.publicKeyData.bytes)
    }

    /** SPKI with an RSA exponent above 2^32. */
    fun bigExponentRsaSpki(): SubjectPublicKeyInfo {
        val n = (rsa().public as JcaRsaPublicKey).modulus
        return SubjectPublicKeyInfo(AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, DERNull.INSTANCE), RSAPublicKey(n, BigInteger.ONE.shiftLeft(33).add(BigInteger.ONE)))
    }

    private fun defaultSigAlg(kp: KeyPair): String = when (kp.public.algorithm) {
        "EC" -> "SHA256withECDSA"
        "DSA" -> "SHA256withDSA"
        else -> "SHA256withRSA"
    }
}
