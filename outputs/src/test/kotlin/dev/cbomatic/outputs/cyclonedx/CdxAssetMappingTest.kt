package dev.cbomatic.outputs.cyclonedx

import dev.cbomatic.api.ActionOwner
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.AssetType
import dev.cbomatic.api.CaRole
import dev.cbomatic.api.CertExtension
import dev.cbomatic.api.CertRole
import dev.cbomatic.api.CertificateProps
import dev.cbomatic.api.Component
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.EntropyClass
import dev.cbomatic.api.KeyKind
import dev.cbomatic.api.KeyProps
import dev.cbomatic.api.Location
import dev.cbomatic.api.Occurrence
import dev.cbomatic.api.ProtocolProps
import dev.cbomatic.api.RelationKind
import dev.cbomatic.api.SecretKeyProps
import dev.cbomatic.api.Severity
import dev.cbomatic.api.Usage
import dev.cbomatic.outputs.Fx
import dev.cbomatic.outputs.csv.Table9Group
import dev.cbomatic.outputs.csv.Table9Rows
import dev.cbomatic.outputs.cyclonedx.CdxTest.assertProp
import dev.cbomatic.outputs.cyclonedx.CdxTest.obj
import dev.cbomatic.outputs.cyclonedx.CdxTest.path
import dev.cbomatic.outputs.cyclonedx.CdxTest.prop
import dev.cbomatic.outputs.cyclonedx.CdxTest.str
import dev.cbomatic.outputs.schema.CdxValidator
import java.time.Instant
import java.util.Locale
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

class CdxAssetMappingTest {
    private val doc: JsonObject by lazy { CdxTest.valid(CdxTest.defaultCtx()) }

    private fun c(ref: String) = CdxTest.component(doc, ref)

    private fun strings(o: JsonObject, key: String) = o.getValue(key).jsonArray.map { it.jsonPrimitive.content }

    @Test
    fun `every asset is a cryptographic-asset with the shared name, other components are libraries`() {
        val comps = CdxTest.components(doc)
        val inv = Fx.inventory()
        assertEquals(inv.assets.map { it.bomRef }.sorted() + inv.components.map { it.ref }.sorted(), comps.map { it.str("bom-ref") })
        inv.assets.forEach { a ->
            val o = c(a.bomRef)
            assertEquals("cryptographic-asset", o.str("type"))
            assertEquals(a.name, o.str("name"))
            assertEquals(listOf("type", "bom-ref", "name", "cryptoProperties", "evidence", "properties"), o.keys.toList())
        }
        inv.components.forEach { assertEquals("library", c(it.ref).str("type")) }
        assertProp(c(Fx.APP.ref), "cbomatic:owner", "APP")
        assertProp(c(Fx.OKHTTP.ref), "cbomatic:owner", "LIBRARY")
        assertEquals("4.12.0", c(Fx.OKHTTP.ref).str("version"))
        assertProp(c(Fx.OKHTTP.ref), "cbomatic:finding:LIB-OKHTTP-OLD", "MEDIUM: message of LIB-OKHTTP-OLD")
    }

    @Test
    fun `names never differ between the CSV files and the CBOM`() {
        val rows = Table9Rows(Fx.ctx())
        val csv = Table9Group.entries.flatMap { rows.rows(it) }.associate { it.asset.bomRef to it.name }
        assertTrue(csv.size >= 10)
        csv.forEach { (ref, name) -> assertEquals(name, c(ref).str("name"), ref) }
        assertEquals("RSA-1024-public-key", c(Fx.KEY).str("name"))
        assertEquals("apk-signer:ab12ab12ab12ab12", c(Fx.SIGNER).str("name"))
        assertEquals("ISRG Root X1", c(Fx.CA).str("name"))
    }

    @Test
    fun `algorithm properties, oid and the always-present asset properties`() {
        val aes = c(Fx.AES)
        val ap = aes.path("cryptoProperties", "algorithmProperties")
        assertEquals("algorithm", aes.obj("cryptoProperties").str("assetType"))
        assertEquals(listOf("primitive", "algorithmFamily", "mode", "cryptoFunctions", "classicalSecurityLevel"), ap.keys.toList())
        assertEquals("ae", ap.str("primitive"))
        assertEquals("AES", ap.str("algorithmFamily"))
        assertEquals("gcm", ap.str("mode"))
        assertEquals(listOf("decrypt", "encrypt"), strings(ap, "cryptoFunctions"))
        assertEquals("256", ap.str("classicalSecurityLevel"))
        assertEquals("2.16.840.1.101.3.4.1.46", aes.obj("cryptoProperties").str("oid"))
        mapOf(
            "cbomatic:status" to "QUANTUM_RESISTANT", "cbomatic:quantumStatus" to "QUANTUM_RESISTANT", "cbomatic:severity" to "INFO",
            "cbomatic:actionOwner" to "none", "cbomatic:ruleIds" to "SYM-OK", "cbomatic:usage" to "CALLED", "cbomatic:owner" to "APP,LIBRARY",
            "cbomatic:confidence" to "HIGH", "cbomatic:hndlExposure" to "unknown",
        ).forEach { (k, v) -> assertProp(aes, k, v) }
        val names = aes.getValue("properties").jsonArray.map { it.jsonObject.str("name") }
        assertEquals(names.sorted(), names, "properties sorted by name")
    }

    @Test
    fun `severity, action owner and rule ids come from the hits, values outside the registry enums go to properties`() {
        val rsa = c(Fx.RSA)
        assertProp(rsa, "cbomatic:severity", "HIGH")
        assertProp(rsa, "cbomatic:actionOwner", "vendor-now")
        assertProp(rsa, "cbomatic:ruleIds", "QV-RSA,WEAK-RSA-1024")
        assertProp(rsa, "cbomatic:status", "WEAK_NOW")
        assertProp(rsa, "cbomatic:quantumStatus", "QUANTUM_VULNERABLE")
        assertProp(rsa, "cbomatic:occurrencesOmitted", "2")
        val ap = rsa.path("cryptoProperties", "algorithmProperties")
        assertFalse("algorithmFamily" in ap, "RSA is not a 1.7 family")
        assertProp(rsa, "cbomatic:algorithmFamily", "RSA")
        assertEquals("1024", ap.str("parameterSetIdentifier"))
        val hostile = c(Fx.HOSTILE)
        assertEquals("unknown", hostile.path("cryptoProperties", "algorithmProperties").str("primitive"))
        assertProp(hostile, "cbomatic:raw", "=HYPERLINK(\"http://x.example\",\"a,b\")")
        assertProp(hostile, "cbomatic:ruleIds", "UNKNOWN-ALG")
    }

    @Test
    fun `keys, secrets, templates and pins map to related-crypto-material`() {
        val key = c(Fx.KEY).path("cryptoProperties", "relatedCryptoMaterialProperties")
        assertEquals(listOf("type", "size", "fingerprint", "relatedCryptographicAssets"), key.keys.toList())
        assertEquals("public-key", key.str("type"))
        assertEquals(Fx.SPKI, key.obj("fingerprint").str("content"))
        assertEquals(listOf("algorithm" to Fx.RSA), key.getValue("relatedCryptographicAssets").jsonArray.map { it.jsonObject.str("type") to it.jsonObject.str("ref") })
        assertProp(c(Fx.KEY), "cbomatic:keyKind", "signing-key")

        val secret = c(Fx.SECRET)
        val sp = secret.path("cryptoProperties", "relatedCryptoMaterialProperties")
        assertEquals("secret-key", sp.str("type"))
        assertEquals("128", sp.str("size"))
        assertEquals("auth_key", sp.str("id"), "declared id")
        assertFalse("fingerprint" in sp, "low-entropy secret: no hash at all")
        assertProp(secret, "cbomatic:keyKind", "hardcoded-secret")
        assertProp(secret, "cbomatic:provenance:relatedCryptoMaterialProperties.id", "declared")
        assertProp(secret, "cbomatic:finding:FIND-HARDCODED-KEY", "CRITICAL: message of FIND-HARDCODED-KEY")
        val methods = secret.obj("evidence").getValue("identity").jsonArray.single().jsonObject.getValue("methods").jsonArray.map { it.jsonObject.str("technique") }
        assertTrue("attestation" in methods, methods.toString())

        val kd = c(Fx.KEYDEF).path("cryptoProperties", "relatedCryptoMaterialProperties")
        assertEquals(listOf("type", "id", "size", "securedBy"), kd.keys.toList())
        assertEquals("key", kd.str("type"))
        assertEquals("auth", kd.str("id"))
        assertEquals("StrongBox", kd.obj("securedBy").str("mechanism"))
        assertProp(c(Fx.KEYDEF), "cbomatic:unobservable:relatedCryptoMaterialProperties.state", "device-generated")

        val pin = c(Fx.PIN_FREE).path("cryptoProperties", "relatedCryptoMaterialProperties")
        assertEquals("digest", pin.str("type"))
        assertEquals("sha256/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/abcde=", pin.str("value"))
        assertFalse("relatedCryptographicAssets" in pin)
        assertProp(c(Fx.PIN_FREE), "cbomatic:hosts", "*.example.com,api.example.com")
        val matched = c(Fx.PIN_MATCHED).path("cryptoProperties", "relatedCryptoMaterialProperties")
        assertEquals(listOf("certificate" to Fx.CA), matched.getValue("relatedCryptographicAssets").jsonArray.map { it.jsonObject.str("type") to it.jsonObject.str("ref") })
    }

    @Test
    fun `certificates always carry serial and fingerprint when known, and both references`() {
        val signer = c(Fx.SIGNER)
        val cp = signer.path("cryptoProperties", "certificateProperties")
        assertEquals(
            listOf("serialNumber", "subjectName", "issuerName", "notValidBefore", "notValidAfter", "certificateFormat", "fingerprint", "relatedCryptographicAssets"),
            cp.keys.toList(),
        )
        assertEquals("01", cp.str("serialNumber"))
        assertEquals("2020-01-01T00:00:00Z", cp.str("notValidBefore"))
        assertEquals("X.509", cp.str("certificateFormat"))
        assertEquals("SHA-256", cp.obj("fingerprint").str("alg"))
        assertEquals(Fx.SIGNER_SHA, cp.obj("fingerprint").str("content"))
        assertEquals(
            listOf("signatureAlgorithm" to Fx.SIG, "publicKey" to Fx.KEY),
            cp.getValue("relatedCryptographicAssets").jsonArray.map { it.jsonObject.str("type") to it.jsonObject.str("ref") },
        )
        assertProp(signer, "cbomatic:role", "apk-signer")
        assertProp(signer, "cbomatic:unobservable:certificateFileExtension", "not-in-artefact")
        val ca = c(Fx.CA)
        assertProp(ca, "cbomatic:unobservable:serialNumber", "not-in-artefact")
        val technique = ca.obj("evidence").getValue("identity").jsonArray.single().jsonObject.getValue("methods").jsonArray.single().jsonObject.str("technique")
        assertEquals("hash-comparison", technique)
    }

    @Test
    fun `protocols - platform default, several versions, cipher suites`() {
        val def = c(Fx.TLS_DEFAULT)
        assertEquals(JsonObject(mapOf("type" to Json.parseToJsonElement("\"tls\""))), def.path("cryptoProperties", "protocolProperties"))
        assertProp(def, "cbomatic:unobservable:protocolProperties.version", "platform-default")
        assertProp(def, "cbomatic:unobservable:protocolProperties.cipherSuites", "platform-default")
        assertProp(def, "cbomatic:stack", "platform")
        assertProp(def, "cbomatic:platformRange", "API 24–35: TLS 1.0–1.3")
        val ex = c(Fx.TLS_EXPLICIT)
        val pp = ex.path("cryptoProperties", "protocolProperties")
        assertFalse("version" in pp, "two explicit versions: no version field")
        assertProp(ex, "cbomatic:versions", "1.2,1.3")
        assertEquals(listOf("TLS_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"), pp.getValue("cipherSuites").jsonArray.map { it.jsonObject.str("name") })
        assertNull(prop(ex, "cbomatic:unobservable:protocolProperties.version"))
    }

    @Test
    fun `evidence - occurrences, identity confidence and techniques`() {
        val aes = c(Fx.AES).obj("evidence")
        val id = aes.getValue("identity").jsonArray.single().jsonObject
        assertEquals(listOf("field", "confidence", "concludedValue", "methods"), id.keys.toList())
        assertEquals("name", id.str("field"))
        assertEquals("0.9", id.str("confidence"))
        assertEquals("AES-256-GCM", id.str("concludedValue"))
        val method = id.getValue("methods").jsonArray.single().jsonObject
        assertEquals("binary-analysis", method.str("technique"))
        assertEquals("javax.crypto.Cipher.getInstance", method.str("value"))
        val occ = aes.getValue("occurrences").jsonArray.map { it.jsonObject }
        assertEquals(listOf("location", "symbol", "offset"), occ[0].keys.toList())
        assertEquals("classes.dex", occ[0].str("location"))
        assertEquals("10", occ[0].str("offset"))

        val mixed = Fx.asset(
            Fx.AES, AssetType.ALGORITHM, Fx.alg("AES-256-GCM", "AES/GCM/NoPadding", "AES", "ae"),
            listOf(
                Occurrence(Fx.APP.ref, Location("AndroidManifest.xml", null, null), null, emptyList(), "manifest", Confidence.LOW, Usage.CONFIG),
                Occurrence(Fx.APP.ref, Location("classes.dex", null, null), "Cipher.getInstance", emptyList(), "dex", Confidence.MEDIUM, Usage.CALLED),
            ),
        )
        val e = CdxTest.component(CdxTest.valid(CdxTest.defaultCtx(Fx.ctx(Fx.inventory(listOf(mixed))))), Fx.AES).obj("evidence")
        val id2 = e.getValue("identity").jsonArray.single().jsonObject
        assertEquals("0.6", id2.str("confidence"))
        assertEquals(
            listOf(Triple("binary-analysis", "0.6", "Cipher.getInstance"), Triple("manifest-analysis", "0.3", "manifest")),
            id2.getValue("methods").jsonArray.map { it.jsonObject.let { m -> Triple(m.str("technique"), m.str("confidence"), m.str("value")) } },
        )
    }

    @Test
    fun `dependencies - callers depend on, implementers provide, every asset has an empty entry`() {
        val deps = doc.getValue("dependencies").jsonArray.map { it.jsonObject }
        val refs = deps.map { it.str("ref") }
        assertEquals(refs.sorted(), refs)
        val byRef = deps.associateBy { it.str("ref") }
        val inv = Fx.inventory()
        inv.assets.forEach { assertEquals(setOf("ref"), byRef.getValue(it.bomRef).keys, it.bomRef) }
        val app = strings(byRef.getValue(Fx.APP.ref), "dependsOn")
        assertTrue(Fx.AES in app && Fx.SECRET in app && Fx.TLS_DEFAULT in app)
        assertFalse(Fx.MLKEM in app)
        assertEquals(listOf(Fx.AES), strings(byRef.getValue(Fx.OKHTTP.ref), "provides"))
        assertEquals(listOf(Fx.MLKEM), strings(byRef.getValue(Fx.NATIVE.ref), "provides"), "a CAPABILITY asset that exists is provided")
        val subject = doc.obj("metadata").obj("component").str("bom-ref")
        assertEquals(inv.components.map { it.ref }.sorted(), strings(byRef.getValue(subject), "dependsOn"))
        val comp = doc.getValue("compositions").jsonArray.single().jsonObject
        assertEquals("complete", comp.str("aggregate"))
        assertEquals(listOf(subject), strings(comp, "assemblies"))
        val reduced = CdxTest.valid(CdxTest.defaultCtx(Fx.ctx(Fx.inventory(level = CoverageLevel.REDUCED))))
        assertEquals("incomplete", reduced.getValue("compositions").jsonArray.single().jsonObject.str("aggregate"))
    }

    @Test
    fun `platform, protector, capabilities and the remaining shapes validate`() {
        val platform = Component("comp:platform:android:0000000000000004", ComponentKind.PLATFORM, "android", null, null, "android", emptyList())
        val protector = Component("comp:protector:dexguard:0000000000000005", ComponentKind.PROTECTOR, "DexGuard", "9.0", null, "android", emptyList())
        val bc = Component("comp:library:bouncy-castle:0000000000000006", ComponentKind.LIBRARY, "Bouncy Castle", "1.70", "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.70", "android", listOf("AES", "ML-KEM-768"))
        val ec = Fx.asset(
            "alg:ecdsa-p-256:0000000000000007", AssetType.ALGORITHM,
            Fx.alg("ECDSA-P-256-SHA-256", "SHA256withECDSA", "ECDSA", "signature", functions = listOf("sign", "unwrap", "wrap")).copy(curve = "nist/P-256", nistQLevel = 0),
            listOf(Fx.occ("classes.dex", platform)),
        )
        val priv = Fx.asset(
            "key:ec-private-key:0000000000000008", AssetType.KEY, KeyProps("private-key", 256, "P-256", Fx.SPKI, KeyKind.EMBEDDED, "TEE", true),
            listOf(Fx.occ("assets/k.pem")), relations = mapOf(RelationKind.ALGORITHM to listOf(ec.bomRef)), keyAlgBase = "EC",
        )
        val hi = Fx.asset(
            "secret:aes-256-bit-hardcoded-key:0000000000000009", AssetType.SECRET_KEY,
            SecretKeyProps("AES", ArgValue.Secret(32, false, EntropyClass.HIGH), "9a".repeat(32), "javax.crypto.spec.SecretKeySpec.<init>", "APP"),
            listOf(Fx.occ("classes.dex", protector)), hits = listOf(Fx.hit("FIND-HARDCODED-KEY", Severity.HIGH, ActionOwner.LIBRARY_OWNER)),
        )
        val cert = Fx.asset(
            "cert:embedded:000000000000000a", AssetType.CERTIFICATE,
            CertificateProps(
                "ef".repeat(32), "7b", "CN=Embedded", "CN=Embedded CA", Instant.parse("2024-01-01T00:00:00Z"), Instant.parse("2030-01-01T00:00:00Z"),
                listOf(CertRole.TRUST_ANCHOR, CertRole.EMBEDDED), CaRole.LEAF, "pem",
                listOf(CertExtension("2.5.29.19", "basicConstraints", true, "CA:false"), CertExtension("1.2.3.4", null, false, "x")),
                false, null, false, false,
            ),
            listOf(Fx.occ("res/raw/ca.pem")),
        )
        val tls = Fx.asset(
            "proto:tls-bundled:000000000000000b", AssetType.PROTOCOL,
            ProtocolProps("tls", "bundled:conscrypt@2.5", listOf("1.3"), null, "TLSv1.3", listOf("TLS_AES_256_GCM_SHA384"), listOf("x25519", "X25519MLKEM768"), null, null, emptyList(), emptyList(), "platform"),
            listOf(Fx.occ("classes.dex")),
        )
        val inv = Fx.inventory(listOf(ec, priv, hi, cert, tls)).let { it.copy(components = (it.components + listOf(platform, protector, bc)).sortedBy { c -> c.ref }) }
        val d = CdxTest.valid(CdxTest.defaultCtx(Fx.ctx(inv)))
        assertEquals("Android platform crypto provider", CdxTest.component(d, platform.ref).str("name"))
        assertProp(CdxTest.component(d, protector.ref), "cbomatic:unobservable:crypto", "protector-internal")
        val bcc = CdxTest.component(d, bc.ref)
        assertProp(bcc, "cbomatic:capabilities", "AES; ML-KEM-768")
        assertEquals("pkg:maven/org.bouncycastle/bcprov-jdk18on@1.70", bcc.str("purl"))
        val deps = d.getValue("dependencies").jsonArray.map { it.jsonObject }.associateBy { it.str("ref") }
        assertEquals(emptyList(), strings(deps.getValue(bc.ref), "provides"))
        assertEquals(listOf(ec.bomRef), strings(deps.getValue(platform.ref), "provides"))
        assertEquals(listOf(hi.bomRef), strings(deps.getValue(protector.ref), "provides"))
        val eca = CdxTest.component(d, ec.bomRef)
        val ap = eca.path("cryptoProperties", "algorithmProperties")
        assertEquals("nist/P-256", ap.str("ellipticCurve"))
        assertEquals("ECDSA", ap.str("algorithmFamily"))
        assertEquals(listOf("other", "sign"), strings(ap, "cryptoFunctions"))
        assertProp(eca, "cbomatic:cryptoFunctions", "unwrap,wrap")
        assertEquals("0", ap.str("nistQuantumSecurityLevel"))
        val pk = CdxTest.component(d, priv.bomRef)
        assertEquals("EC-256-private-key", pk.str("name"))
        val pkp = pk.path("cryptoProperties", "relatedCryptoMaterialProperties")
        assertEquals("private-key", pkp.str("type"))
        assertEquals("TEE", pkp.obj("securedBy").str("mechanism"))
        assertFalse("value" in pkp, "never a private key value")
        val hip = CdxTest.component(d, hi.bomRef).path("cryptoProperties", "relatedCryptoMaterialProperties")
        assertEquals("9a".repeat(32), hip.obj("fingerprint").str("content"))
        assertEquals("256", hip.str("size"))
        val cc = CdxTest.component(d, cert.bomRef)
        val cp = cc.path("cryptoProperties", "certificateProperties")
        assertEquals("pem", cp.str("certificateFileExtension"))
        val ext = cp.getValue("certificateExtensions").jsonArray.map { it.jsonObject }
        assertEquals("basicConstraints", ext[0].str("commonExtensionName"))
        assertEquals("1.2.3.4", ext[1].str("customExtensionName"))
        assertProp(cc, "cbomatic:role", "trust-anchor,embedded")
        val tc = CdxTest.component(d, tls.bomRef)
        val tp = tc.path("cryptoProperties", "protocolProperties")
        assertEquals("1.3", tp.str("version"))
        assertEquals(listOf("X25519MLKEM768", "x25519"), strings(tp.getValue("cipherSuites").jsonArray.single().jsonObject, "tlsGroups"))
        assertProp(tc, "cbomatic:appliesToStack", "platform")
        assertProp(tc, "cbomatic:stack", "bundled:conscrypt@2.5")
    }

    @Test
    fun `no vulnerabilities section and no banned words`() {
        val text = CdxTest.text(CdxTest.defaultCtx())
        assertFalse("vulnerabilities" in doc)
        assertFalse("\"vulnerabilities\"" in text)
        val lower = text.lowercase(Locale.ROOT)
        listOf("quantum-safe", "quantum safe", "compliant", "certified", "approved").forEach { assertFalse(it in lower, it) }
    }

    @Test
    fun `the enums the writer guards match the bundled bom schema`() {
        val schema = Json.parseToJsonElement(CdxValidator.resource("bom-1.7.schema.json").use { it.readBytes().toString(Charsets.UTF_8) }).jsonObject
        val cp = schema.path("definitions", "cryptoProperties", "properties")
        fun enumAt(o: JsonObject) = o.getValue("enum").jsonArray.map { it.jsonPrimitive.content }.toSet()
        val ap = cp.path("algorithmProperties", "properties")
        assertEquals(enumAt(ap.obj("primitive")), CdxEnums.PRIMITIVES)
        assertEquals(enumAt(ap.obj("mode")), CdxEnums.MODES)
        assertEquals(enumAt(ap.obj("padding")), CdxEnums.PADDINGS)
        assertEquals(enumAt(ap.path("cryptoFunctions", "items")), CdxEnums.FUNCTIONS)
        assertEquals(enumAt(cp.path("relatedCryptoMaterialProperties", "properties", "state")), CdxEnums.KEY_STATES)
        assertEquals(enumAt(cp.path("protocolProperties", "properties", "type")), CdxEnums.PROTOCOL_TYPES)
        assertTrue("AES" in CdxEnums.FAMILIES && "RSASSA-PKCS1" in CdxEnums.FAMILIES && "RSA" !in CdxEnums.FAMILIES)
        assertTrue("nist/P-256" in CdxEnums.CURVES && "secg/secp256r1" in CdxEnums.CURVES)
    }
}
