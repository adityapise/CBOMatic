package dev.cbomatic.engine.normalise

import dev.cbomatic.engine.normalise.Norm.CIPHER
import dev.cbomatic.engine.normalise.Norm.SIGNATURE
import dev.cbomatic.engine.normalise.Norm.one
import kotlin.test.Test
import kotlin.test.assertEquals

/** F02c: a cipher or signature whose key may have several sizes names all of them. */
class RsaSizeListTest {
    @Test
    fun `the name of every RSA use carries the sizes`() {
        val sizes = mapOf("keySizes" to "1024,2048")
        val names = listOf(
            "RSA/ECB/PKCS1Padding" to CIPHER, "RSA/ECB/OAEPWithSHA-256AndMGF1Padding" to CIPHER,
            "SHA256withRSA" to SIGNATURE, "SHA256withRSA/PSS" to SIGNATURE,
        ).map { (raw, sink) -> one(raw, sink, sizes) }
        for (p in names) {
            assertEquals(true, p.registryName?.endsWith(" (1024 or 2048)"), p.registryName)
            assertEquals("1024,2048", p.properties[dev.cbomatic.api.IdentityKeys.KEY_SIZES], p.registryName)
            assertEquals(null, p.keySize)
        }
    }
}
