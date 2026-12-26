package dev.cbomatic.outputs.cyclonedx

import dev.cbomatic.api.AssetType
import dev.cbomatic.api.CaRole
import dev.cbomatic.api.CertRole
import dev.cbomatic.api.CertificateProps
import dev.cbomatic.api.Component
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.FieldPath
import dev.cbomatic.api.KeyKind
import dev.cbomatic.api.KeyProps
import dev.cbomatic.api.KeyTemplateProps
import dev.cbomatic.api.PinProps
import dev.cbomatic.api.ProtocolProps
import dev.cbomatic.api.Provenance
import dev.cbomatic.api.Taxonomy
import dev.cbomatic.api.UnobservableReason
import dev.cbomatic.api.Usage
import dev.cbomatic.outputs.Fx
import dev.cbomatic.outputs.cyclonedx.CdxTest.obj
import dev.cbomatic.outputs.cyclonedx.CdxTest.path
import dev.cbomatic.outputs.cyclonedx.CdxTest.props
import dev.cbomatic.outputs.cyclonedx.CdxTest.str
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject

/**
 * §8.2 / §10 #8: every "not observable" path written once; the field is omitted, the reason is a
 * `cbomatic:unobservable:<field>` property, and the whole CBOM validates against the bundled schemas.
 */
class CdxUnobservablePathsTest {
    private val rsa = "alg:rsa:0000000000000101"
    private val modeless = "alg:aes:0000000000000102"
    private val key = "key:key:0000000000000103"
    private val template = "keydef:anon:0000000000000104"
    private val pin = "pin:sha256-pin:0000000000000105"
    private val pinCert = "cert:cert:0000000000000106"
    private val tls = "proto:tls-platform:0000000000000107"
    private val protector = Component("comp:protector:jiagu:0000000000000108", ComponentKind.PROTECTOR, "Jiagu", null, null, "android", emptyList())

    /** (component ref, field, reason): one row per path. */
    private val paths: List<Triple<String, String, UnobservableReason>> = listOf(
        Triple(rsa, "algorithmProperties.cryptoFunctions", UnobservableReason.RUNTIME_VALUE),
        Triple(rsa, "algorithmProperties.classicalSecurityLevel", UnobservableReason.RUNTIME_VALUE),
        Triple(rsa, "algorithmProperties.parameterSetIdentifier", UnobservableReason.RUNTIME_VALUE),
        Triple(modeless, "algorithmProperties.mode", UnobservableReason.RUNTIME_VALUE),
        Triple(pinCert, "serialNumber", UnobservableReason.NOT_IN_ARTEFACT),
        Triple(pinCert, "subjectName", UnobservableReason.NOT_IN_ARTEFACT),
        Triple(pinCert, "issuerName", UnobservableReason.NOT_IN_ARTEFACT),
        Triple(pinCert, "notValidBefore", UnobservableReason.NOT_IN_ARTEFACT),
        Triple(pinCert, "notValidAfter", UnobservableReason.NOT_IN_ARTEFACT),
        Triple(pinCert, "certificateFileExtension", UnobservableReason.NOT_IN_ARTEFACT),
        Triple(key, "relatedCryptoMaterialProperties.id", UnobservableReason.NOT_IN_ARTEFACT),
        Triple(key, "relatedCryptoMaterialProperties.state", UnobservableReason.NOT_IN_ARTEFACT),
        Triple(key, "relatedCryptoMaterialProperties.creationDate", UnobservableReason.NOT_IN_ARTEFACT),
        Triple(key, "relatedCryptoMaterialProperties.activationDate", UnobservableReason.NOT_IN_ARTEFACT),
        Triple(key, "relatedCryptoMaterialProperties.size", UnobservableReason.RUNTIME_VALUE),
        Triple(template, "relatedCryptoMaterialProperties.id", UnobservableReason.RUNTIME_VALUE),
        Triple(template, "relatedCryptoMaterialProperties.state", UnobservableReason.DEVICE_GENERATED),
        Triple(template, "relatedCryptoMaterialProperties.creationDate", UnobservableReason.DEVICE_GENERATED),
        Triple(template, "relatedCryptoMaterialProperties.activationDate", UnobservableReason.DEVICE_GENERATED),
        Triple(template, "relatedCryptoMaterialProperties.size", UnobservableReason.RUNTIME_VALUE),
        Triple(pin, "relatedCryptoMaterialProperties.size", UnobservableReason.NOT_IN_ARTEFACT),
        Triple(pin, "relatedCryptoMaterialProperties.state", UnobservableReason.NOT_IN_ARTEFACT),
        Triple(tls, "protocolProperties.version", UnobservableReason.PLATFORM_DEFAULT),
        Triple(tls, "protocolProperties.cipherSuites", UnobservableReason.PLATFORM_DEFAULT),
        Triple(protector.ref, "crypto", UnobservableReason.PROTECTOR_INTERNAL),
        Triple(SUBJECT, "appSigningCertSha256", UnobservableReason.NOT_IN_ARTEFACT),
    )

    private fun inventory() = Fx.inventory(
        listOf(
            Fx.asset(rsa, AssetType.ALGORITHM, Fx.alg(null, "RSA", "RSA", "pke").copy(taxonomy = Taxonomy.RSA), listOf(Fx.occ("classes.dex"))),
            // A model-provided reason (from the engine) is written as given: AES with a runtime mode.
            Fx.asset(modeless, AssetType.ALGORITHM, Fx.alg("AES-128", "AES", "AES", "block-cipher", functions = listOf("encrypt"), classical = 128), listOf(Fx.occ("classes.dex")))
                .copy(unobservable = sortedMapOf(FieldPath("algorithmProperties.mode") to UnobservableReason.RUNTIME_VALUE)),
            Fx.asset(key, AssetType.KEY, KeyProps("public-key", null, null, null, KeyKind.EMBEDDED, null, false), listOf(Fx.occ("assets/pub.der"))),
            Fx.asset(
                template, AssetType.KEY_TEMPLATE,
                KeyTemplateProps(null, null, "default", listOf("sign"), emptyList(), emptyList(), emptyList(), null, null, null, null),
                listOf(Fx.occ("classes.dex")),
            ),
            Fx.asset(pin, AssetType.PIN, PinProps("sha256", "Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyMDA=", emptyList(), "okhttp", null, "okhttp:0", 1, null), listOf(Fx.occ("classes.dex"))),
            Fx.asset(
                pinCert, AssetType.CERTIFICATE,
                CertificateProps("12".repeat(32), null, null, null, null, null, listOf(CertRole.PINNED), CaRole.ROOT, null, emptyList(), true, null, false, true),
                listOf(Fx.occ("res/xml/network_security_config.xml")),
            ),
            Fx.asset(
                tls, AssetType.PROTOCOL,
                ProtocolProps("tls", "platform", null, null, null, null, null, null, null, emptyList(), emptyList(), "platform"),
                listOf(Fx.occ("AndroidManifest.xml", usage = Usage.CONFIG)),
            ),
        ),
    ).let { it.copy(components = (it.components + protector).sortedBy { c -> c.ref }) }

    private fun owner(doc: JsonObject, ref: String): JsonObject =
        if (ref == SUBJECT) doc.obj("metadata").obj("component") else CdxTest.component(doc, ref)

    @Test
    fun `every unobservable path is written once and the CBOM validates`() {
        val doc = CdxTest.valid(CdxTest.defaultCtx(Fx.ctx(inventory())))
        for ((ref, field, reason) in paths) {
            val values = props(owner(doc, ref))["cbomatic:unobservable:$field"]
            assertEquals(listOf(CdxProps.kebab(reason)), values, "$ref $field")
        }
        // No property name appears twice on one component.
        (CdxTest.components(doc) + owner(doc, SUBJECT)).forEach { c ->
            val names = props(c).filterValues { it.size > 1 }
            assertTrue(names.isEmpty(), "duplicate properties on ${c["bom-ref"]}: $names")
        }
        assertEquals(UnobservableReason.entries.toSet(), paths.map { it.third }.toSet(), "every reason is exercised")
    }

    @Test
    fun `unobservable fields are omitted, not null`() {
        val doc = CdxTest.valid(CdxTest.defaultCtx(Fx.ctx(inventory())))
        val ap = CdxTest.component(doc, rsa).path("cryptoProperties", "algorithmProperties")
        assertEquals(listOf("primitive"), ap.keys.toList())
        val cp = CdxTest.component(doc, pinCert).path("cryptoProperties", "certificateProperties")
        assertEquals(listOf("certificateFormat", "fingerprint"), cp.keys.toList())
        val kp = CdxTest.component(doc, key).path("cryptoProperties", "relatedCryptoMaterialProperties")
        assertEquals(listOf("type"), kp.keys.toList())
        val tp = CdxTest.component(doc, template).path("cryptoProperties", "relatedCryptoMaterialProperties")
        assertEquals(listOf("type"), tp.keys.toList())
        val pp = CdxTest.component(doc, tls).path("cryptoProperties", "protocolProperties")
        assertEquals(listOf("type"), pp.keys.toList())
        assertFalse(": null" in CdxTest.text(CdxTest.defaultCtx(Fx.ctx(inventory()))), "no JSON null")
    }

    @Test
    fun `declared supplement values replace the unobservable marker and record provenance`() {
        val base = inventory()
        val declaredKey = base.assets.single { it.bomRef == key }.copy(
            provenance = sortedMapOf(CdxAssets.STATE to Provenance.DECLARED, CdxAssets.CREATION to Provenance.DECLARED),
            declared = sortedMapOf(CdxAssets.STATE to "active", CdxAssets.CREATION to "2026-11-01T00:00:00Z"),
        )
        val inv = base.copy(assets = base.assets.map { if (it.bomRef == key) declaredKey else it })
        val c = CdxTest.component(CdxTest.valid(CdxTest.defaultCtx(Fx.ctx(inv))), key)
        val kp = c.path("cryptoProperties", "relatedCryptoMaterialProperties")
        assertEquals("active", kp.str("state"))
        assertEquals("2026-11-01T00:00:00Z", kp.str("creationDate"))
        val p = props(c)
        assertFalse("cbomatic:unobservable:relatedCryptoMaterialProperties.state" in p)
        assertEquals(listOf("declared"), p["cbomatic:provenance:relatedCryptoMaterialProperties.state"])
        assertEquals(listOf("not-in-artefact"), p["cbomatic:unobservable:relatedCryptoMaterialProperties.activationDate"])
    }

    private companion object {
        const val SUBJECT = "<subject>"
    }
}
