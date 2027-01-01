package dev.cbomatic.outputs.cyclonedx

import dev.cbomatic.api.BomRefs
import dev.cbomatic.api.CertRole
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.SdkSubject
import dev.cbomatic.api.SignerCertRef
import dev.cbomatic.outputs.Fx
import dev.cbomatic.outputs.csv.Disclaimer
import dev.cbomatic.outputs.cyclonedx.CdxTest.assertProp
import dev.cbomatic.outputs.cyclonedx.CdxTest.obj
import dev.cbomatic.outputs.cyclonedx.CdxTest.prop
import dev.cbomatic.outputs.cyclonedx.CdxTest.props
import dev.cbomatic.outputs.cyclonedx.CdxTest.str
import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

class CdxMetadataTest {
    private val always = listOf(
        "cbomatic:artefactRole", "cbomatic:codeBytesShare", "cbomatic:coverageLevel", "cbomatic:deterministic",
        "cbomatic:disclaimer", "cbomatic:evaluationDate", "cbomatic:identityScheme", "cbomatic:nonDefaultOptions",
        "cbomatic:rulePack", "cbomatic:scanComplete", "cbomatic:supplementSha256",
    )

    @Test
    fun `top level and metadata keys are in A8 order`() {
        val doc = CdxTest.valid(CdxTest.defaultCtx(Fx.ctx { it.copy(product = it.product.copy(author = "Compliance team")) }))
        assertEquals(listOf("bomFormat", "specVersion", "serialNumber", "version", "metadata", "components", "dependencies", "compositions"), doc.keys.toList())
        assertEquals("1.7", doc.str("specVersion"))
        assertEquals("urn:uuid:${CdxTest.FIXED_UUID}", doc.str("serialNumber"))
        val md = doc.obj("metadata")
        assertEquals(listOf("timestamp", "lifecycles", "tools", "authors", "supplier", "component", "properties"), md.keys.toList())
        assertEquals("2027-04-16T09:30:00Z", md.str("timestamp"))
        assertEquals("post-build", md.getValue("lifecycles").jsonArray.single().jsonObject.str("phase"))
    }

    @Test
    fun `every metadata property is present, sorted, with values from the inventory`() {
        val md = CdxTest.valid(CdxTest.defaultCtx()).obj("metadata")
        val names = md.getValue("properties").jsonArray.map { it.jsonObject.str("name") }
        assertEquals(always, names, "always present, sorted by name, no anomalousInput")
        assertProp(md, "cbomatic:artefactRole", "shipped")
        assertProp(md, "cbomatic:codeBytesShare", "97.40")
        assertProp(md, "cbomatic:coverageLevel", "FULL")
        assertProp(md, "cbomatic:deterministic", "true")
        assertProp(md, "cbomatic:evaluationDate", "2027-04-16")
        assertProp(md, "cbomatic:identityScheme", "1")
        assertProp(md, "cbomatic:nonDefaultOptions", "none")
        assertProp(md, "cbomatic:rulePack", "cbomatic-default 2026.12.0 2026-12-20")
        assertProp(md, "cbomatic:scanComplete", "true")
        assertProp(md, "cbomatic:supplementSha256", "none")
        assertProp(md, "cbomatic:disclaimer", Disclaimer.text(CdxTest.defaultCtx()))
    }

    @Test
    fun `anomalous input, custom policy, supplement and non-default options`() {
        val sup = "ab".repeat(32)
        val inv = Fx.inventory(nonDefault = listOf("--max-entries 10", "--policy <path>")).let {
            it.copy(
                toolInfo = it.toolInfo.copy(rulePack = it.toolInfo.rulePack.copy(custom = true)),
                runInfo = it.runInfo.copy(supplementSha256 = sup, deterministic = false),
            )
        }
        val md = CdxTest.valid(CdxTest.defaultCtx(Fx.ctx(inv) { it.copy(anomalousInput = true) })).obj("metadata")
        assertProp(md, "cbomatic:anomalousInput", "true")
        assertProp(md, "cbomatic:rulePack", "custom policy")
        assertProp(md, "cbomatic:supplementSha256", sup)
        assertProp(md, "cbomatic:deterministic", "false")
        assertProp(md, "cbomatic:nonDefaultOptions", "--max-entries 10; --policy <path>")
    }

    @Test
    fun `tools list CBOMatic with its hash, rule pack, pin-db and registry dates`() {
        val inv = Fx.inventory().let { it.copy(toolInfo = it.toolInfo.copy(sha256 = "AB".repeat(32))) }
        val tools = CdxTest.valid(CdxTest.defaultCtx(Fx.ctx(inv))).obj("metadata").obj("tools").getValue("components").jsonArray.map { it.jsonObject }
        assertEquals(listOf("CBOMatic", "CBOMatic rule pack cbomatic-default", "CBOMatic pin-db", "CycloneDX cryptography-defs.json"), tools.map { it.str("name") })
        assertEquals(listOf("application", "data", "data", "data"), tools.map { it.str("type") })
        assertEquals(listOf("0.1.0", "2026.12.0", "2026-12-19", "2026-12-01"), tools.map { it.str("version") })
        val hash = tools[0].getValue("hashes").jsonArray.single().jsonObject
        assertEquals("SHA-256", hash.str("alg"))
        assertEquals("ab".repeat(32), hash.str("content"))
        val noHash = CdxTest.valid(CdxTest.defaultCtx()).obj("metadata").obj("tools").getValue("components").jsonArray[0].jsonObject
        assertFalse("hashes" in noHash, "no tool hash when ToolInfo.sha256 is null")
    }

    @Test
    fun `authors and supplier come from the product flags and are omitted without them`() {
        val md = CdxTest.valid(CdxTest.defaultCtx(Fx.ctx { it.copy(product = it.product.copy(author = "Compliance team")) })).obj("metadata")
        assertEquals("Compliance team", md.getValue("authors").jsonArray.single().jsonObject.str("name"))
        assertEquals("Example Fintech Pvt Ltd", md.obj("supplier").str("name"))
        val bare = CdxTest.valid(CdxTest.defaultCtx(Fx.ctx { it.copy(product = it.product.copy(author = null, supplier = null)) })).obj("metadata")
        assertFalse("authors" in bare)
        assertFalse("supplier" in bare)
    }

    @Test
    fun `metadata component is the artefact with hashes, version and per-entry hash children`() {
        val entries = sortedMapOf("classes.dex" to "11".repeat(32), "lib/arm64-v8a/libx.so" to "22".repeat(32), "signer-spki" to "33".repeat(32))
        val inv = Fx.inventory().let { it.copy(subject = it.subject.copy(provenance = it.subject.provenance.copy(entryHashes = entries))) }
        val doc = CdxTest.valid(CdxTest.defaultCtx(Fx.ctx(inv)))
        val c = doc.obj("metadata").obj("component")
        assertEquals(listOf("type", "bom-ref", "name", "version", "hashes", "components", "properties"), c.keys.toList())
        assertEquals("application", c.str("type"))
        assertEquals(BomRefs.subjectRef("com.example.bank", "bank-release.apk", Fx.SHA), c.str("bom-ref"))
        assertEquals("com.example.bank", c.str("name"))
        assertEquals("4.2.0 (420)", c.str("version"))
        assertEquals(Fx.SHA, c.getValue("hashes").jsonArray.single().jsonObject.str("content"))
        val files = c.getValue("components").jsonArray.map { it.jsonObject }
        assertEquals(listOf("classes.dex", "lib/arm64-v8a/libx.so", "signer-spki"), files.map { it.str("name") })
        assertTrue(files.all { it.str("type") == "file" })
        assertEquals(entries.keys.map { BomRefs.fileRef(it) }, files.map { it.str("bom-ref") })
        assertEquals("22".repeat(32), files[1].getValue("hashes").jsonArray.single().jsonObject.str("content"))
        assertProp(c, "cbomatic:signerCert:apk-signer", Fx.SIGNER_SHA)
        assertProp(c, "cbomatic:unobservable:appSigningCertSha256", "not-in-artefact")
        val deps = doc.getValue("dependencies").jsonArray.map { it.jsonObject }.associateBy { it.str("ref") }
        assertTrue(entries.keys.all { BomRefs.fileRef(it) in deps }, "every file child has a dependencies entry")
    }

    /** The CBOM of an app says itself which calls of its React Native code are missing (H08b). */
    @Test
    fun `the Hermes notes of an app are in the CBOM, other signals are not`() {
        val signals = listOf(
            CoverageSignal("CODE-SHARE", "share", CoverageLevel.MINIMAL, emptyList()),
            CoverageSignal("HERMES-HASH-MISMATCH", "checksum", null, emptyList()),
            CoverageSignal("HERMES-NOT-FOLLOWED", "one use", CoverageLevel.REDUCED, emptyList()),
        )
        val inv = Fx.inventory().let { it.copy(coverage = it.coverage.copy(signals = signals)) }
        val c = CdxTest.valid(CdxTest.defaultCtx(Fx.ctx(inv))).obj("metadata").obj("component")
        assertProp(c, "cbomatic:coverageSignal:HERMES-HASH-MISMATCH", "checksum")
        assertProp(c, "cbomatic:coverageSignal:HERMES-NOT-FOLLOWED", "one use")
        assertNull(prop(c, "cbomatic:coverageSignal:CODE-SHARE"))
    }

    @Test
    fun `declared app-signing certificate and upload signer`() {
        val app = "cd".repeat(32)
        val inv = Fx.inventory().let {
            val prov = it.subject.provenance.copy(appSigningCertSha256 = app, signerCerts = listOf(SignerCertRef(Fx.SIGNER_SHA, CertRole.UPLOAD_KEY)))
            it.copy(subject = it.subject.copy(provenance = prov))
        }
        val c = CdxTest.valid(CdxTest.defaultCtx(Fx.ctx(inv))).obj("metadata").obj("component")
        assertProp(c, "cbomatic:appSigningCertSha256", app)
        assertProp(c, "cbomatic:provenance:appSigningCertSha256", "declared")
        assertProp(c, "cbomatic:signerCert:upload-key", Fx.SIGNER_SHA)
        assertNull(prop(c, "cbomatic:unobservable:appSigningCertSha256"))
    }

    @Test
    fun `SDK-in-host mode describes the SDK as a library with the host as properties`() {
        val sdk = SdkSubject(listOf("com.paykit", "com.paykit.core"), only = false, name = "PayKit", version = "4.2.0")
        val inv = Fx.inventory().let { it.copy(subject = it.subject.copy(sdkSubject = sdk)) }
        val doc = CdxTest.valid(CdxTest.defaultCtx(Fx.ctx(inv)))
        val c = doc.obj("metadata").obj("component")
        assertEquals("library", c.str("type"))
        assertEquals("PayKit", c.str("name"))
        assertEquals("4.2.0", c.str("version"))
        val ref = BomRefs.subjectRef("PayKit", "bank-release.apk", Fx.SHA)
        assertEquals(ref, c.str("bom-ref"))
        assertProp(c, "cbomatic:hostAppId", "com.example.bank")
        assertProp(c, "cbomatic:hostVersion", "4.2.0 (420)")
        assertProp(c, "cbomatic:subjectPackages", "com.paykit,com.paykit.core")
        val assemblies = doc.getValue("compositions").jsonArray.single().jsonObject.getValue("assemblies").jsonArray
        assertEquals(ref, assemblies.single().jsonPrimitive.content)
        val unnamed = inv.copy(subject = inv.subject.copy(sdkSubject = sdk.copy(name = null, version = null)))
        val c2 = CdxTest.valid(CdxTest.defaultCtx(Fx.ctx(unnamed))).obj("metadata").obj("component")
        assertEquals("com.paykit, com.paykit.core", c2.str("name"))
        assertFalse("version" in c2)
    }

    @Test
    fun `timestamp is UTC with Z in default mode and omitted with reproducible`() {
        val ts = Instant.parse("2027-04-16T23:59:58.123456Z")
        val md = CdxTest.valid(Fx.ctx { it.copy(reproducible = false, timestamp = ts) }).obj("metadata")
        assertEquals("2027-04-16T23:59:58Z", md.str("timestamp"))
        val repro = CdxTest.valid(Fx.ctx { it.copy(reproducible = true, timestamp = ts) }).obj("metadata")
        assertFalse("timestamp" in repro)
        assertTrue(props(repro).getValue("cbomatic:disclaimer").single().contains(" on reproducible build, "))
    }
}
