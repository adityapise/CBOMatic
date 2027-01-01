package dev.cbomatic.analyzers.material

import dev.cbomatic.analyzers.material.MaterialTestSupport.scanApk
import dev.cbomatic.api.PrivateKeyFound
import dev.cbomatic.api.WorkCounter
import dev.cbomatic.fixtures.android.FakeContext
import java.math.BigInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo
import org.bouncycastle.asn1.sec.ECPrivateKey
import org.bouncycastle.asn1.sec.SECObjectIdentifiers
import org.bouncycastle.asn1.teletrust.TeleTrusTObjectIdentifiers
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers

/** F02f: an EC private key says which curve it uses; curves of one size stay apart. */
class PrivateKeyCurveTest {
    private val curves = mapOf(
        SECObjectIdentifiers.secp192k1 to 192, SECObjectIdentifiers.secp224k1 to 224, SECObjectIdentifiers.secp224r1 to 224,
        TeleTrusTObjectIdentifiers.brainpoolP224r1 to 224, SECObjectIdentifiers.secp256k1 to 256, SECObjectIdentifiers.secp256r1 to 256,
        SECObjectIdentifiers.secp384r1 to 384,
    )

    private fun pkcs8(curve: ASN1ObjectIdentifier, bits: Int): ByteArray =
        PrivateKeyInfo(AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, curve), ECPrivateKey(bits, BigInteger.TWO)).encoded

    @Test
    fun `the curve of a PKCS8 and of a SEC1 key is kept`() {
        for ((curve, bits) in curves) {
            val keys = listOf(
                PrivateKeys.pkcs8(pkcs8(curve, bits), FakeContext.DEFAULT_LIMITS, WorkCounter(20_000)),
                PrivateKeys.sec1(ECPrivateKey(bits, BigInteger.TWO, curve).encoded),
            )
            for (k in keys) assertEquals(Triple("EC", bits, curve.id), Triple(k?.keyType, k?.size, k?.curve), curve.id)
        }
    }

    @Test
    fun `an unknown curve is named, with no size`() {
        val k = PrivateKeys.pkcs8(pkcs8(ASN1ObjectIdentifier("1.3.6.1.4.1.99999.1"), 256), FakeContext.DEFAULT_LIMITS, WorkCounter(20_000))
        assertEquals(Triple(null, "1.3.6.1.4.1.99999.1", null), Triple(k?.size, k?.curve, k?.derivedSpkiSha256))
    }

    @Test
    fun `a private value outside the curve's range has no public key hash`() {
        val order = ECNamedCurveTable.getByOID(SECObjectIdentifiers.secp384r1).n
        for (d in listOf(BigInteger.ZERO, order)) {
            val k = PrivateKeys.sec1(ECPrivateKey(384, d, SECObjectIdentifiers.secp384r1).encoded)
            assertEquals(Triple(384, "EC private value out of range", null), Triple(k?.size, k?.unsupported, k?.derivedSpkiSha256), "$d".take(8))
        }
    }

    @Test
    fun `the scan passes the curve on`() {
        val run = scanApk(mapOf("assets/k.pk8" to pkcs8(SECObjectIdentifiers.secp224k1, 224)))
        assertEquals(listOf("1.3.132.0.32"), run.all<PrivateKeyFound>().map { it.curve })
    }
}
