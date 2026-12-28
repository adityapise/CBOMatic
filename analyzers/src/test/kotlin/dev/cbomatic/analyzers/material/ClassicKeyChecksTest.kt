package dev.cbomatic.analyzers.material

import dev.cbomatic.analyzers.material.MaterialTestSupport.b64
import dev.cbomatic.analyzers.material.MaterialTestSupport.pemBytes
import dev.cbomatic.analyzers.material.MaterialTestSupport.scanApk
import dev.cbomatic.analyzers.material.MaterialTestSupport.scanNative
import dev.cbomatic.api.PublicKeyFound
import dev.cbomatic.fixtures.ElfBuilder
import java.security.KeyPairGenerator
import java.util.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import org.bouncycastle.asn1.DERBitString
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.bouncycastle.asn1.x9.X962Parameters
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import org.bouncycastle.jce.provider.BouncyCastleProvider

/** C13: a bare Ed25519, X25519, Ed448, X448 or EC header (or one with a point off its curve) is not a key. */
class ClassicKeyChecksTest {
    private fun bytes(h: String): ByteArray = h.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    /** RFC 8410 SubjectPublicKeyInfo up to the BIT STRING's unused-bits byte, and the key length behind it. */
    private val edwards = mapOf(
        "X25519" to (bytes("302a300506032b656e032100") to 32),
        "X448" to (bytes("3042300506032b656f033900") to 56),
        "Ed25519" to (bytes("302a300506032b6570032100") to 32),
        "Ed448" to (bytes("3043300506032b6571033a00") to 57),
    )
    private val x25519 = edwards.getValue("X25519").first
    private val ed25519 = edwards.getValue("Ed25519").first

    /** P-256, P-384, P-521 headers up to the unused-bits byte. */
    private val ecHeaders = listOf(
        "3059301306072a8648ce3d020106082a8648ce3d030107034200",
        "3076301006072a8648ce3d020106052b8104002203 6200".replace(" ", ""),
        "30819b301006072a8648ce3d020106052b8104002303818600",
    ).map { bytes(it) }

    private val noise = ByteArray(4096).also { Random(13).nextBytes(it) }

    private fun join(parts: List<ByteArray>): ByteArray = parts.fold(ByteArray(0)) { all, p -> all + p }

    private fun lib(data: ByteArray): ByteArray =
        ElfBuilder().segment(ElfBuilder.PT_LOAD, ElfBuilder.PF_R or ElfBuilder.PF_X, data).build()

    private fun nativeKeys(data: ByteArray): List<String> =
        scanNative(mapOf("lib/arm64-v8a/libcrypto.so" to lib(data))).all<PublicKeyFound>().map { it.spkiBase64 }

    private fun real(name: String): ByteArray = KeyPairGenerator.getInstance(name, BouncyCastleProvider()).generateKeyPair().public.encoded

    private fun ec(curve: String, point: ByteArray): ByteArray = SubjectPublicKeyInfo(
        AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, ECNamedCurveTable.getOID(curve)), DERBitString(point),
    ).encoded

    private fun fileRun(name: String, data: ByteArray) = scanApk(mapOf(name to data.copyOf()))

    private fun assertFileRejected(der: ByteArray, message: String) {
        for ((name, data) in listOf("assets/a.der" to der, "assets/a.pem" to pemBytes("PUBLIC KEY", der))) {
            val run = fileRun(name, data)
            assertEquals(emptyList(), run.all<PublicKeyFound>(), "$message $name")
            assertEquals(listOf(MaterialScanner.MALFORMED), run.codes(), "$message $name")
        }
    }

    @Test
    fun `tables of Edwards and Montgomery headers give no key, plain, padded or before random bytes`() {
        val headers = edwards.values.map { it.first }
        for (gap in listOf(0, 4, 20, 36, 52)) {
            val table = join(headers.map { it + ByteArray(gap) })
            for (data in listOf(table, noise + table, table + noise, noise + table + noise)) {
                assertEquals(emptyList(), nativeKeys(data), "gap $gap")
            }
        }
        // Padding that is not zero: only the neighbour headers give these away.
        val padded = join(headers.map { it + ByteArray(4) { 0x55 } })
        assertEquals(emptyList(), nativeKeys(padded + noise))
    }

    @Test
    fun `a bare or all-zero header as a key file is malformed`() {
        for ((name, h) in edwards) assertFileRejected(h.first + ByteArray(h.second), name)
        assertFileRejected((x25519 + ed25519 + x25519 + ed25519).copyOf(44), "table")
    }

    @Test
    fun `an all-zero key is not a key in a library, one set byte is`() {
        assertEquals(emptyList(), nativeKeys(ed25519 + ByteArray(32)))
        val almost = ed25519 + ByteArray(31) + byteArrayOf(1)
        assertEquals(listOf(b64(almost)), nativeKeys(almost))
    }

    @Test
    fun `real Edwards and Montgomery keys stay, alone, back to back and in padded tables`() {
        for (name in edwards.keys) {
            val a = real(name)
            val b = real(name)
            assertEquals(listOf(b64(a)), nativeKeys(noise + a + noise), name)
            assertEquals(listOf(b64(a)), nativeKeys(noise + a), name)
        }
        val keys = listOf("X25519", "Ed25519", "Ed25519", "X448", "Ed448").map { real(it) }
        for (pad in listOf(0, 4, 20, 84)) {
            assertEquals(keys.map { b64(it) }, nativeKeys(join(keys.map { it + ByteArray(pad) })), "pad $pad")
        }
    }

    @Test
    fun `a header 43 bytes before another leaves no room for a key, 44 bytes does`() {
        val key = real("Ed25519")
        assertEquals(emptyList(), nativeKeys(noise + ed25519 + noise.copyOf(31) + key))
        val first = ed25519 + noise.copyOf(32)
        assertEquals(listOf(b64(first), b64(key)), nativeKeys(first + key))
    }

    @Test
    fun `a 448-bit header reaches as far as its own key would`() {
        val ed448 = edwards.getValue("Ed448").first
        val key = real("Ed25519")
        // 68 bytes behind the Ed448 header its 57 key bytes are not over yet; at 69 they are.
        assertEquals(emptyList(), nativeKeys(ed448 + noise.copyOf(56) + key))
        val first = ed448 + noise.copyOf(57)
        assertEquals(listOf(b64(first), b64(key)), nativeKeys(first + key))
    }

    @Test
    fun `EC headers give no key, alone, in a table or before random bytes`() {
        val table = join(ecHeaders)
        val padded = join(ecHeaders.map { it + ByteArray(38) })
        for (data in listOf(table + noise, padded + noise, table + ByteArray(4096), padded + ByteArray(4096))) {
            assertEquals(emptyList(), nativeKeys(data))
            assertEquals(emptyList(), nativeKeys(noise + data))
        }
        for (h in ecHeaders) {
            // The first point byte says "uncompressed", the coordinates are not on the curve.
            assertEquals(emptyList(), nativeKeys(h + byteArrayOf(4) + noise))
        }
    }

    @Test
    fun `an EC point off its curve is malformed in a key file and silent in a library`() {
        val curve = "secp256r1"
        val point = ECNamedCurveTable.getByName(curve).g.getEncoded(false)
        val off = point.copyOf().also { it[64] = (it[64] + 1).toByte() }
        val bad = mapOf(
            "off curve" to off,
            "zero" to ByteArray(65).also { it[0] = 4 },
            "infinity" to byteArrayOf(0),
            "empty" to ByteArray(0),
            "short" to point.copyOf(40),
            "huge" to ByteArray(3000) { 4 },
            "prefix" to point.copyOf().also { it[0] = 9 },
        )
        for ((name, p) in bad) {
            assertFileRejected(ec(curve, p), name)
            val run = scanNative(mapOf("lib/arm64-v8a/libcrypto.so" to lib(noise + ec(curve, p) + noise)))
            assertEquals(emptyList(), run.all<PublicKeyFound>(), name)
            assertEquals(emptyList(), run.codes().filter { it == MaterialScanner.MALFORMED }, name)
        }
    }

    @Test
    fun `a real key behind a rejected EC header stays`() {
        val key = real("Ed25519")
        assertEquals(listOf(b64(key)), nativeKeys(ecHeaders[0] + key + noise))
    }

    @Test
    fun `every named curve keeps a real point, compressed or not, and refuses a bad one`() {
        val names = ECNamedCurveTable.getNames().toList().map { it as String }
        for (name in names) {
            val oid = ECNamedCurveTable.getOID(name)
            val g = ECNamedCurveTable.getByOID(oid).g
            for (compressed in listOf(false, true)) {
                val good = ec(name, g.getEncoded(compressed))
                assertEquals(false, ClassicKeyChecks.offCurve(good), "$name $compressed")
            }
            val bad = g.getEncoded(false).also { it[it.size - 1] = (it[it.size - 1] + 1).toByte() }
            assertEquals(true, ClassicKeyChecks.offCurve(ec(name, bad)), name)
        }
    }

    @Test
    fun `explicit parameters and unknown curves behave as before`() {
        val x9 = ECNamedCurveTable.getByName("secp256r1")
        val explicit = SubjectPublicKeyInfo(AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, X962Parameters(x9)), byteArrayOf(1, 2, 3))
        assertEquals(false, ClassicKeyChecks.offCurve(explicit.encoded))
        val unknown = SubjectPublicKeyInfo(
            AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, org.bouncycastle.asn1.ASN1ObjectIdentifier("1.3.6.1.4.1.99999.1")),
            ByteArray(65),
        ).encoded
        assertEquals(false, ClassicKeyChecks.offCurve(unknown))
        assertEquals(listOf(b64(unknown)), fileRun("assets/a.der", unknown).all<PublicKeyFound>().map { it.spkiBase64 })
    }

    @Test
    fun `cut and damaged EC keys never throw`() {
        val random = Random(7)
        val key = ec("secp521r1", ECNamedCurveTable.getByName("secp521r1").g.getEncoded(true))
        for (n in 0..key.size) ClassicKeyChecks.offCurve(key.copyOf(n))
        repeat(20_000) {
            val damaged = key.copyOf()
            repeat(3) { damaged[random.nextInt(damaged.size)] = random.nextInt(256).toByte() }
            ClassicKeyChecks.offCurve(damaged)
        }
    }
}
