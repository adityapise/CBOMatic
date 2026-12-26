package dev.cbomatic.outputs.cyclonedx

import dev.cbomatic.api.ActionOwner
import dev.cbomatic.api.AlgorithmProps
import dev.cbomatic.api.ArtefactProvenance
import dev.cbomatic.api.Asset
import dev.cbomatic.api.AssetIdentity
import dev.cbomatic.api.AssetNames
import dev.cbomatic.api.AssetType
import dev.cbomatic.api.BomRefs
import dev.cbomatic.api.CaRole
import dev.cbomatic.api.CertRole
import dev.cbomatic.api.CertificateProps
import dev.cbomatic.api.Component
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.Coverage
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CryptoProps
import dev.cbomatic.api.Hndl
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.Inventory
import dev.cbomatic.api.KeyKind
import dev.cbomatic.api.KeyProps
import dev.cbomatic.api.KeyTemplateProps
import dev.cbomatic.api.Location
import dev.cbomatic.api.Occurrence
import dev.cbomatic.api.PackRef
import dev.cbomatic.api.Platform
import dev.cbomatic.api.ProtocolProps
import dev.cbomatic.api.QuantumStatus
import dev.cbomatic.api.RelationKind
import dev.cbomatic.api.RuleHit
import dev.cbomatic.api.RunInfo
import dev.cbomatic.api.ScanSubject
import dev.cbomatic.api.Severity
import dev.cbomatic.api.SignerCertRef
import dev.cbomatic.api.Status
import dev.cbomatic.api.Taxonomy
import dev.cbomatic.api.ToolInfo
import dev.cbomatic.api.Usage
import dev.cbomatic.outputs.csv.OutputContext
import dev.cbomatic.outputs.csv.ProductDeclarations
import java.nio.file.Files
import java.nio.file.Path
import java.time.Instant
import java.time.LocalDate
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Reproduces the DESIGN A.8 sample from an equivalent Inventory. The sample is abridged, so the check is "the sample
 * is contained in our output": every object key of the sample is present with the same value and in the same relative
 * key order; arrays of objects match element by element (any position: our components are sorted by bom-ref, the
 * sample is not); arrays of strings must be equal; a sample string ending in " …" is a prefix. Elided hashes and refs
 * are filled with fixed values (resource `cdx-sample/a8-sample.json`).
 *
 * One deliberate difference: the key's name. The sample prints `RSA-2048 public key`; CBOMatic prints the shared
 * display name of [AssetNames] (`RSA-2048-public-key`, A.2 display name, same as the CSV `Name`; P17 owner decision
 * 20 Dec 2026), so the resource takes the name from [AssetNames].
 */
class CdxSampleTest {
    private val artefactSha = "5d1c" + "ab".repeat(30)
    private val signerSha = "9f2c4e1b7a6d5c3e" + "cd".repeat(24)
    private val spki = "a3b4" + "ef".repeat(30)
    private val dexSha = "c1".repeat(32)
    private val spkiEntrySha = "c2".repeat(32)
    private val toolSha = "aa".repeat(32)

    private val app = Component("comp:app:com-example-pay:0000000000000a01", ComponentKind.APP, "com.example.pay", "4.2.0", null, "android", emptyList())
    private val bc = Component(
        "comp:library:bouncy-castle:41ce000000000001", ComponentKind.LIBRARY, "Bouncy Castle", "1.70", null, "android",
        listOf("AES", "ChaCha20-Poly1305", "ML-KEM-768", "RSA"),
    )
    private val platform = Component("comp:platform:android:0000000000000a02", ComponentKind.PLATFORM, "android", null, null, "android", emptyList())

    private val aes = "alg:aes-128-gcm:1f0e000000000001"
    private val sig = "alg:sha256withrsa:77aa000000000001"
    private val key = "key:rsa-2048-public-key:a3b4000000000001"
    private val cert = "cert:apk-signer:c0de000000000001"
    private val keydef = "keydef:auth-key:3f9a000000000001"
    private val tls = "proto:tls-platform:8e21000000000001"

    private fun occ(c: Component, file: String, symbol: String? = null, offset: Long? = null, sink: String? = null, analyzer: String = "dex", usage: Usage = Usage.CALLED) =
        Occurrence(c.ref, Location(file, symbol, offset), sink, emptyList(), analyzer, Confidence.HIGH, usage)

    private fun hit(id: String, sev: Severity, owner: ActionOwner, message: String = "m") = RuleHit(id, sev, owner, message, "w", emptyList(), emptyList())

    @Suppress("LongParameterList")
    private fun asset(
        ref: String,
        type: AssetType,
        props: CryptoProps,
        occ: Occurrence,
        status: Status,
        quantum: QuantumStatus,
        hits: List<RuleHit> = emptyList(),
        relations: Map<RelationKind, List<String>> = emptyMap(),
        inheritedFrom: String? = null,
        keyBase: String? = null,
    ) = Asset(
        bomRef = ref, name = AssetNames.of(props, keyBase), identity = AssetIdentity(key = ref), type = type, props = props,
        relations = relations.toSortedMap(), occurrences = listOf(occ), status = status, quantumStatus = quantum, statusInheritedFrom = inheritedFrom,
        ruleHits = hits, provenance = sortedMapOf(), unobservable = sortedMapOf(),
    )

    private fun alg(registry: String?, raw: String, family: String, taxonomy: Taxonomy, primitive: String, mode: String?, keySize: Int?, paramSet: String?, functions: List<String>, oid: String, classical: Int, nistQ: Int, hndl: Hndl) =
        AlgorithmProps(
            raw = raw, base = raw.substringBefore('/'), registryName = registry, family = family, taxonomy = taxonomy, primitive = primitive,
            mode = mode, padding = null, keySize = keySize, paramSet = paramSet, curve = null, digest = null, mgfDigest = null, tagLengthBits = null,
            iterations = null, functions = functions, purpose = null, provider = null, oid = oid, classicalLevel = classical, nistQLevel = nistQ,
            hndl = hndl, flags = emptyList(),
        )

    private fun inventory(): Inventory {
        val assets = listOf(
            asset(
                aes, AssetType.ALGORITHM,
                alg("AES-128-GCM", "AES/GCM/NoPadding", "AES", Taxonomy.SYM, "ae", "gcm", 128, "128", listOf("decrypt", "encrypt"), "2.16.840.1.101.3.4.1.6", 128, 1, Hndl.NO),
                occ(app, "classes.dex", "Lcom/example/pay/crypto/Box;->seal([B)[B", 4410, "javax.crypto.Cipher.getInstance"),
                Status.QUANTUM_RESISTANT, QuantumStatus.QUANTUM_RESISTANT, listOf(hit("SYM-OK", Severity.INFO, ActionOwner.NONE)),
            ),
            asset(
                sig, AssetType.ALGORITHM,
                alg(null, "SHA256withRSA", "RSASSA-PKCS1", Taxonomy.RSA, "signature", null, 2048, null, listOf("verify"), "1.2.840.113549.1.1.11", 112, 0, Hndl.NO),
                occ(platform, "APK Signing Block", analyzer = "signing"), Status.QUANTUM_VULNERABLE, QuantumStatus.QUANTUM_VULNERABLE,
                listOf(hit("QV-RSA", Severity.LOW, ActionOwner.PLATFORM)),
            ),
            asset(
                key, AssetType.KEY, KeyProps("public-key", 2048, null, spki, KeyKind.SIGNING_KEY, null, false),
                occ(platform, "APK Signing Block", analyzer = "signing"), Status.QUANTUM_VULNERABLE, QuantumStatus.QUANTUM_VULNERABLE,
                relations = mapOf(RelationKind.ALGORITHM to listOf(sig)), inheritedFrom = sig, keyBase = "RSA",
            ),
            asset(
                cert, AssetType.CERTIFICATE,
                CertificateProps(
                    signerSha, "5a1f00", "CN=Example Fintech, O=Example, C=IN", "CN=Example Fintech, O=Example, C=IN",
                    Instant.parse("2024-01-01T00:00:00Z"), Instant.parse("2049-01-01T00:00:00Z"), listOf(CertRole.APK_SIGNER), CaRole.LEAF,
                    null, emptyList(), false, null, false, false,
                ),
                occ(platform, "APK Signing Block", analyzer = "signing"), Status.QUANTUM_VULNERABLE, QuantumStatus.QUANTUM_VULNERABLE,
                relations = mapOf(RelationKind.SIGNATURE_ALG to listOf(sig), RelationKind.PUBLIC_KEY to listOf(key)), inheritedFrom = key,
            ),
            asset(
                keydef, AssetType.KEY_TEMPLATE,
                KeyTemplateProps("auth_key", 256, "observed", listOf("decrypt", "encrypt"), listOf("GCM"), listOf("NoPadding"), emptyList(), true, null, null, null),
                occ(app, "classes.dex", sink = "KeyGenParameterSpec.Builder.<init>"), Status.QUANTUM_RESISTANT, QuantumStatus.QUANTUM_RESISTANT,
                relations = mapOf(RelationKind.ALGORITHM to listOf("alg:aes-256-gcm:0000000000000002")),
            ),
            asset(
                tls, AssetType.PROTOCOL,
                ProtocolProps("tls", "platform", null, null, null, null, null, null, null, listOf("TRUST_ALL"), emptyList(), "platform"),
                occ(app, "AndroidManifest.xml", analyzer = "manifest", usage = Usage.CONFIG), Status.WEAK_NOW, QuantumStatus.QUANTUM_VULNERABLE,
                listOf(
                    hit("FIND-TRUST-ALL", Severity.CRITICAL, ActionOwner.VENDOR_NOW, "X509TrustManager accepts every certificate (class com.example.pay.debug.Lax)"),
                    hit("QV-TLS-KEX", Severity.LOW, ActionOwner.PLATFORM),
                ),
            ),
        ).sortedBy { it.bomRef }
        val prov = ArtefactProvenance(
            artefactSha, sortedMapOf("classes.dex" to dexSha, "signer-spki" to spkiEntrySha), listOf(SignerCertRef(signerSha, CertRole.APK_SIGNER)), null, "pre-protection",
        )
        return Inventory(
            subject = ScanSubject("com.example.pay-4.2.0.apk", artefactSha, InputKind.APK, Platform.ANDROID, "com.example.pay", "4.2.0", 420, prov, null),
            components = listOf(app, bc, platform).sortedBy { it.ref },
            assets = assets,
            componentNotes = emptyList(),
            coverage = Coverage(CoverageLevel.FULL, 9_740, 10_000, emptyList(), emptyList()),
            diagnostics = emptyList(),
            toolInfo = ToolInfo(
                "0.1.0", toolSha, PackRef("default", "2027.04.0", LocalDate.of(2027, 4, 16), LocalDate.of(2027, 10, 16), false),
                LocalDate.of(2027, 4, 1), LocalDate.of(2026, 2, 24),
            ),
            runInfo = RunInfo(LocalDate.of(2027, 4, 16), sortedMapOf(), emptyList(), null, true, true, 0, emptyList(), emptyList()),
        )
    }

    private fun ctx() = OutputContext(
        inventory = inventory(),
        product = ProductDeclarations(supplier = "Example Fintech Pvt Ltd", author = "Compliance team"),
        runDate = LocalDate.of(2027, 4, 16),
        reproducible = false,
        timestamp = Instant.parse("2027-04-16T09:30:00Z"),
    )

    private fun expected(): JsonElement {
        val text = requireNotNull(javaClass.getResourceAsStream("/cdx-sample/a8-sample.json")).use { it.readBytes().toString(Charsets.UTF_8) }
        val filled = mapOf(
            "TOOL_SHA" to toolSha, "ARTEFACT_SHA" to artefactSha, "SIGNER_SHA" to signerSha, "KEY_SPKI" to spki, "DEX_SHA" to dexSha,
            "SPKI_SHA" to spkiEntrySha, "SUBJECT_REF" to BomRefs.subjectRef("com.example.pay", "com.example.pay-4.2.0.apk", artefactSha),
            "FILE_DEX_REF" to BomRefs.fileRef("classes.dex"), "FILE_SPKI_REF" to BomRefs.fileRef("signer-spki"),
            "KEY_NAME" to AssetNames.of(KeyProps("public-key", 2048, null, spki, KeyKind.SIGNING_KEY, null, false), "RSA"),
        ).entries.fold(text) { t, (k, v) -> t.replace("\${$k}", v) }
        assertTrue("\${" !in filled, "every placeholder filled")
        return Json.parseToJsonElement(filled)
    }

    @Test
    fun `the A8 sample is reproduced from an equivalent inventory`() {
        val actualText = CdxTest.text(ctx(), CdxTest.FIXED_UUID)
        assertEquals(emptyList(), CdxTest.validator.validate(actualText))
        // For the owner's review: outputs/build/cdx-sample/cbom.cdx.json.
        Files.createDirectories(SAMPLE_DIR)
        Files.writeString(SAMPLE_DIR.resolve(CycloneDxWriter.FILE_NAME), actualText)
        val errors = mutableListOf<String>()
        contains(expected(), Json.parseToJsonElement(actualText), "$", errors)
        assertEquals(emptyList(), errors)
    }

    @Test
    fun `the filled sample itself is schema-valid`() {
        assertEquals(emptyList(), CdxTest.validator.validate(expected().toString()))
    }

    @Test
    fun `the matcher rejects a changed value and a wrong key order`() {
        val actual = Json.parseToJsonElement(CdxTest.text(ctx(), CdxTest.FIXED_UUID))
        val e1 = mutableListOf<String>()
        contains(Json.parseToJsonElement("""{"specVersion":"1.6"}"""), actual, "$", e1)
        assertTrue(e1.isNotEmpty())
        val e2 = mutableListOf<String>()
        contains(Json.parseToJsonElement("""{"version":1,"bomFormat":"CycloneDX"}"""), actual, "$", e2)
        assertTrue(e2.any { "key order" in it }, e2.toString())
    }

    private companion object {
        val SAMPLE_DIR: Path = Path.of("build", "cdx-sample")
    }

    private fun contains(expected: JsonElement, actual: JsonElement, path: String, errors: MutableList<String>) {
        when (expected) {
            is JsonObject -> {
                if (actual !is JsonObject) {
                    errors += "$path: expected an object"
                    return
                }
                expected.forEach { (k, v) ->
                    val a = actual[k]
                    if (a == null) errors += "$path.$k: missing" else contains(v, a, "$path.$k", errors)
                }
                val order = actual.keys.filter { it in expected.keys }
                if (order != expected.keys.filter { it in actual.keys }) errors += "$path: key order $order, sample ${expected.keys}"
            }
            is JsonArray -> {
                if (actual !is JsonArray) {
                    errors += "$path: expected an array"
                    return
                }
                if (expected.all { it is JsonPrimitive }) {
                    if (expected != actual) errors += "$path: $actual, sample $expected"
                    return
                }
                expected.forEachIndexed { i, e ->
                    if (actual.none { a -> mutableListOf<String>().also { contains(e, a, path, it) }.isEmpty() }) errors += "$path[$i]: no element matches $e"
                }
            }
            is JsonPrimitive -> {
                val ok = when {
                    actual !is JsonPrimitive -> false
                    expected.isString && expected.content.endsWith(" …") -> actual.isString && actual.content.startsWith(expected.content.removeSuffix(" …"))
                    else -> expected.isString == actual.isString && expected.content == actual.content
                }
                if (!ok) errors += "$path: $actual, sample $expected"
            }
        }
    }
}
