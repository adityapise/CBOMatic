package dev.cbomatic.engine.merge

import dev.cbomatic.api.AssetType
import dev.cbomatic.api.CaRole
import dev.cbomatic.api.CertRole
import dev.cbomatic.api.CertificateProps
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.KeyKind
import dev.cbomatic.api.KeyProps
import dev.cbomatic.api.Location
import dev.cbomatic.api.PinDbCert
import dev.cbomatic.api.PinDbResult
import dev.cbomatic.api.PinFound
import dev.cbomatic.api.PinProps
import dev.cbomatic.api.Usage
import dev.cbomatic.engine.attribute.ownerHint
import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** A.12 / §8.3 (P11b): a matched pin becomes a Certificates-group CA certificate; an unmatched pin a Keys-group key hash. */
class PinAssetsTest {
    private val base64 = "kIdp6NNEd8wsugYyyIYFsi1ylMCED3hZbSR8ZFsa/A4="
    private val unknownText = "pinned key unknown (likely leaf or private CA). If this is a leaf key, renewal under shorter " +
        "certificate lifetimes (CA/B SC-081) must keep the key or ship a backup pin first."

    private fun pin(result: PinDbResult?) = PinFound(
        Location("classes.dex", "La;->m()V", 4), ownerHint("a"), Usage.CONFIG, Confidence.HIGH, "dex", "sha256", base64,
        listOf("*.example.com", "*.example.com"), "okhttp", null, "okhttp:classes.dex:La;->m()V|*.example.com", 1, result,
    )

    private val we1 = PinDbCert(
        certSha256 = "1dfc1605fbad358d8bc844f76d15203fac9ca5c1a79fd4857ffaf2864fbebf96", label = "WE1",
        subject = "CN=WE1,O=Google Trust Services,C=US", issuer = "CN=GTS Root R4,O=Google Trust Services LLC,C=US",
        notBefore = Instant.parse("2023-12-13T09:00:00Z"), notAfter = Instant.parse("2029-02-20T14:00:00Z"), caRole = CaRole.INTERMEDIATE,
        stores = listOf("apple", "chrome", "microsoft", "mozilla"), inPublicRootStore = true, expired = false,
        keyAlg = "EC", curve = "P-256", keySize = 256, spkiSha256 = "9087".repeat(16),
    )

    @Test
    fun `an unknown pin is one Keys-group pin asset with the unknown-pin text`() {
        val d = PinAssets.of(pin(PinDbResult(null, unknownText))).single()
        assertEquals(AssetType.PIN, d.type)
        assertEquals(Table9Group.KEYS, d.group)
        assertEquals("pinned key sha256/kIdp6NNE…", d.name)
        assertEquals(unknownText, d.text)
        assertEquals("pin|sha256|$base64", d.identityKey)
        val p = d.props as PinProps
        assertNull(p.matchedCertRef)
        assertEquals(listOf("*.example.com"), p.hosts)
        assertTrue(d.bomRef.startsWith("pin:sha256-pin:"))
    }

    @Test
    fun `a pin without a lookup is treated as unknown`() {
        assertEquals(Table9Group.KEYS, PinAssets.of(pin(null)).single().group)
    }

    @Test
    fun `a matched pin gives the CA certificate, its key and the pin linked to the certificate`() {
        val drafts = PinAssets.of(pin(PinDbResult(we1, "pinned: WE1, ECDSA P-256, role intermediate, in public root store")))
        assertEquals(listOf(AssetType.CERTIFICATE, AssetType.KEY, AssetType.PIN), drafts.map { it.type })
        val (cert, key, p) = drafts
        assertEquals(Table9Group.CERTIFICATES, cert.group)
        assertEquals("cert|${we1.certSha256}", cert.identityKey)
        val cp = cert.props as CertificateProps
        assertTrue(cp.fromPinDbOnly)
        assertEquals(listOf(CertRole.PINNED), cp.roles)
        assertEquals(CaRole.INTERMEDIATE, cp.caRole)
        assertEquals(true, cp.inPublicRootStore)
        assertEquals("WE1", cp.pinDbLabel)
        assertNull(cp.fileExtension)
        assertEquals(Table9Group.KEYS, key.group)
        assertEquals("key|public-key|${we1.spkiSha256}", key.identityKey)
        val kp = key.props as KeyProps
        assertEquals("P-256", kp.curve)
        assertEquals(KeyKind.PINNED_KEY_HASH, kp.keyKind)
        assertEquals(Table9Group.CERTIFICATES, p.group)
        assertEquals(cert.bomRef, (p.props as PinProps).matchedCertRef)
        assertEquals("pinned: WE1, ECDSA P-256, role intermediate, in public root store", p.text)
        assertTrue(cert.bomRef.startsWith("cert:we1:"))
    }
}
