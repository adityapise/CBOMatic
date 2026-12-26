package dev.cbomatic.engine.merge

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers

/** Names and OIDs become `ArgValue.Const`, which holds at most 4096 bytes: a longer OID must not reach the merger. */
class CertReaderTest {
    private fun oid(arcs: Int) = ASN1ObjectIdentifier("1.3" + ".1".repeat(arcs))

    private fun spki(alg: AlgorithmIdentifier) = SubjectPublicKeyInfo(alg, ByteArray(8)).encoded

    @Test
    fun `a key with an algorithm OID longer than 4096 characters is not read`() {
        assertEquals(oid(2000).id, assertNotNull(CertReader.publicKey(spki(AlgorithmIdentifier(oid(2000))))).algorithm)
        assertNull(CertReader.publicKey(spki(AlgorithmIdentifier(oid(4000)))))
    }

    @Test
    fun `a curve OID longer than 4096 characters is left out`() {
        val key = assertNotNull(CertReader.publicKey(spki(AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, oid(4000)))))
        assertEquals("EC", key.algorithm)
        assertNull(key.curve)
    }
}
