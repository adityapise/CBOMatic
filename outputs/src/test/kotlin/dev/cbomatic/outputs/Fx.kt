package dev.cbomatic.outputs

import dev.cbomatic.api.ActionOwner
import dev.cbomatic.api.AlgorithmProps
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.ArtefactProvenance
import dev.cbomatic.api.Asset
import dev.cbomatic.api.AssetIdentity
import dev.cbomatic.api.AssetNames
import dev.cbomatic.api.AssetType
import dev.cbomatic.api.CaRole
import dev.cbomatic.api.CertRole
import dev.cbomatic.api.CertificateProps
import dev.cbomatic.api.Component
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.ComponentNote
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.Coverage
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.CryptoProps
import dev.cbomatic.api.EntropyClass
import dev.cbomatic.api.FieldPath
import dev.cbomatic.api.Hndl
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.Inventory
import dev.cbomatic.api.KeyKind
import dev.cbomatic.api.KeyProps
import dev.cbomatic.api.KeyTemplateProps
import dev.cbomatic.api.Location
import dev.cbomatic.api.Occurrence
import dev.cbomatic.api.PackRef
import dev.cbomatic.api.PinProps
import dev.cbomatic.api.Platform
import dev.cbomatic.api.ProtocolProps
import dev.cbomatic.api.Provenance
import dev.cbomatic.api.QuantumStatus
import dev.cbomatic.api.RelationKind
import dev.cbomatic.api.RuleHit
import dev.cbomatic.api.RunInfo
import dev.cbomatic.api.ScanSubject
import dev.cbomatic.api.SecretKeyProps
import dev.cbomatic.api.Severity
import dev.cbomatic.api.SignerCertRef
import dev.cbomatic.api.Status
import dev.cbomatic.api.Taxonomy
import dev.cbomatic.api.ToolInfo
import dev.cbomatic.api.Usage
import dev.cbomatic.outputs.csv.OutputContext
import dev.cbomatic.outputs.csv.ProductDeclarations
import java.time.Instant
import java.time.LocalDate

/** Test inventories built in code (A.18): one asset of every kind, plus a hostile algorithm name. */
internal object Fx {
    const val SHA = "0f1e2d3c4b5a69780f1e2d3c4b5a69780f1e2d3c4b5a69780f1e2d3c4b5a6978"
    const val SIGNER_SHA = "ab12ab12ab12ab12cd34cd34cd34cd34ef56ef56ef56ef56a1b2c3d4e5f60718"
    const val SPKI = "5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f"

    val APP = Component("comp:app:com-example-bank:0000000000000001", ComponentKind.APP, "com.example.bank", null, null, "android", emptyList())
    val OKHTTP = Component("comp:library:okhttp:0000000000000002", ComponentKind.LIBRARY, "okhttp", "4.12.0", null, "android", emptyList())
    val NATIVE = Component("comp:native_lib:libcrypto-so:0000000000000003", ComponentKind.NATIVE_LIB, "libcrypto.so", null, null, "native", emptyList())

    const val AES = "alg:aes-256-gcm:1111111111111111"
    const val RSA = "alg:rsa-1024:2222222222222222"
    const val SIG = "alg:sha256withrsa:3333333333333333"
    const val MLKEM = "alg:ml-kem-768:4444444444444444"
    const val HOSTILE = "alg:hyperlink:5555555555555555"
    const val KEY = "key:rsa-1024-public-key:6666666666666666"
    const val SECRET = "secret:aes-128-bit-hardcoded-key:7777777777777777"
    const val KEYDEF = "keydef:auth:8888888888888888"
    const val PIN_FREE = "pin:sha256-pin:9999999999999999"
    const val PIN_MATCHED = "pin:sha256-pin:aaaaaaaaaaaaaaaa"
    const val SIGNER = "cert:apk-signer:bbbbbbbbbbbbbbbb"
    const val CA = "cert:isrg-root-x1:cccccccccccccccc"
    const val TLS_DEFAULT = "proto:tls-platform:dddddddddddddddd"
    const val TLS_EXPLICIT = "proto:tls-platform:eeeeeeeeeeeeeeee"

    val ID_FIELD = FieldPath("relatedCryptoMaterialProperties.id")

    fun occ(file: String, comp: Component = APP, usage: Usage = Usage.CALLED, symbol: String? = null, offset: Long? = null): Occurrence =
        Occurrence(comp.ref, Location(file, symbol, offset), "javax.crypto.Cipher.getInstance", emptyList(), "dex", Confidence.HIGH, usage)

    fun hit(id: String, sev: Severity, owner: ActionOwner, cwe: List<String> = emptyList()): RuleHit =
        RuleHit(id, sev, owner, "message of $id", "What to do for $id, with a comma.", cwe, emptyList())

    fun alg(
        registryName: String?,
        raw: String,
        base: String,
        primitive: String,
        mode: String? = null,
        functions: List<String> = emptyList(),
        classical: Int? = null,
        oid: String? = null,
        keySize: Int? = null,
    ): AlgorithmProps = AlgorithmProps(
        raw = raw, base = base, registryName = registryName, family = base, taxonomy = Taxonomy.OTHER, primitive = primitive,
        mode = mode, padding = null, keySize = keySize, paramSet = null, curve = null, digest = null, mgfDigest = null, tagLengthBits = null,
        iterations = null, functions = functions, purpose = null, provider = null, oid = oid, classicalLevel = classical, nistQLevel = null,
        hndl = Hndl.UNKNOWN, flags = emptyList(),
    )

    @Suppress("LongParameterList")
    fun asset(
        ref: String,
        type: AssetType,
        props: CryptoProps,
        occurrences: List<Occurrence>,
        status: Status = Status.QUANTUM_RESISTANT,
        quantum: QuantumStatus = QuantumStatus.QUANTUM_RESISTANT,
        hits: List<RuleHit> = emptyList(),
        relations: Map<RelationKind, List<String>> = emptyMap(),
        provenance: Map<FieldPath, Provenance> = emptyMap(),
        declared: Map<FieldPath, String> = emptyMap(),
        omitted: Int = 0,
        keyAlgBase: String? = null,
    ): Asset = Asset(
        bomRef = ref, name = AssetNames.of(props, keyAlgBase), identity = AssetIdentity(key = ref), type = type, props = props, relations = relations.toSortedMap(),
        occurrences = occurrences, status = status, quantumStatus = quantum, statusInheritedFrom = null, ruleHits = hits,
        provenance = provenance.toSortedMap(), unobservable = sortedMapOf(), occurrencesOmitted = omitted,
        declared = declared.toSortedMap(),
    )

    fun allAssets(): List<Asset> = listOf(
        asset(
            AES, AssetType.ALGORITHM,
            alg("AES-256-GCM", "AES/GCM/NoPadding", "AES", "ae", "gcm", listOf("decrypt", "encrypt"), 256, "2.16.840.1.101.3.4.1.46"),
            listOf(occ("classes.dex", APP, symbol = "Lcom/example/bank/Crypto;->enc()V", offset = 10), occ("classes2.dex", OKHTTP, offset = 4)),
            hits = listOf(hit("SYM-OK", Severity.INFO, ActionOwner.NONE)),
        ),
        asset(
            RSA, AssetType.ALGORITHM, alg("RSA-1024", "RSA", "RSA", "pke", keySize = 1024),
            listOf(occ("a.dex"), occ("b.dex"), occ("c.dex"), occ("d.dex")), omitted = 2,
            status = Status.WEAK_NOW, quantum = QuantumStatus.QUANTUM_VULNERABLE,
            hits = listOf(hit("WEAK-RSA-1024", Severity.HIGH, ActionOwner.VENDOR_NOW, listOf("CWE-326")), hit("QV-RSA", Severity.LOW, ActionOwner.VENDOR_PLAN, listOf("CWE-327"))),
        ),
        asset(
            SIG, AssetType.ALGORITHM, alg(null, "SHA256withRSA", "RSA", "signature", functions = listOf("verify"), classical = 112, oid = "1.2.840.113549.1.1.11"),
            listOf(occ("META-INF/CERT.RSA")), status = Status.QUANTUM_VULNERABLE, quantum = QuantumStatus.QUANTUM_VULNERABLE,
        ),
        asset(MLKEM, AssetType.ALGORITHM, alg("ML-KEM-768", "ML-KEM-768", "ML-KEM", "kem"), listOf(occ("lib/arm64-v8a/libcrypto.so", NATIVE, Usage.CAPABILITY)), status = Status.PQC, quantum = QuantumStatus.PQC),
        asset(
            HOSTILE, AssetType.ALGORITHM, alg(null, "=HYPERLINK(\"http://x.example\",\"a,b\")", "OTHER", "unknown"),
            listOf(occ("classes.dex")), status = Status.UNKNOWN, quantum = QuantumStatus.UNKNOWN, hits = listOf(hit("UNKNOWN-ALG", Severity.INFO, ActionOwner.NONE)),
        ),
        asset(
            KEY, AssetType.KEY, KeyProps("public-key", 1024, null, SPKI, KeyKind.SIGNING_KEY, null, false), listOf(occ("META-INF/CERT.RSA")),
            status = Status.WEAK_NOW, quantum = QuantumStatus.QUANTUM_VULNERABLE, relations = mapOf(RelationKind.ALGORITHM to listOf(RSA)),
            keyAlgBase = "RSA",
        ),
        asset(
            SECRET, AssetType.SECRET_KEY,
            SecretKeyProps("AES", ArgValue.Secret(16, true, EntropyClass.LOW), null, "javax.crypto.spec.SecretKeySpec.<init>", "APP"),
            listOf(occ("classes.dex")), status = Status.WEAK_NOW, quantum = QuantumStatus.QUANTUM_RESISTANT,
            hits = listOf(hit("FIND-HARDCODED-KEY", Severity.CRITICAL, ActionOwner.VENDOR_NOW, listOf("CWE-321"))),
            provenance = mapOf(ID_FIELD to Provenance.DECLARED), declared = mapOf(ID_FIELD to "auth_key"),
        ),
        asset(
            KEYDEF, AssetType.KEY_TEMPLATE,
            KeyTemplateProps("auth", 256, "observed", listOf("decrypt", "encrypt"), listOf("GCM"), listOf("NoPadding"), emptyList(), true, null, null, null),
            listOf(occ("classes.dex")),
        ),
        asset(
            PIN_FREE, AssetType.PIN, PinProps("sha256", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/abcde=", listOf("*.example.com", "api.example.com"), "nsc", null, "nsc:0", 1, null),
            listOf(occ("res/xml/network_security_config.xml")),
        ),
        asset(
            PIN_MATCHED, AssetType.PIN, PinProps("sha256", "C5+lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M=", listOf("api.example.com"), "nsc", null, "nsc:0", 1, CA),
            listOf(occ("res/xml/network_security_config.xml")),
        ),
        asset(
            SIGNER, AssetType.CERTIFICATE,
            CertificateProps(
                SIGNER_SHA, "01", "CN=Example Bank,O=Example", "CN=Example Bank,O=Example", Instant.parse("2020-01-01T00:00:00Z"),
                Instant.parse("2050-01-01T00:00:00Z"), listOf(CertRole.APK_SIGNER), CaRole.LEAF, null, emptyList(), false, null, false, false,
            ),
            listOf(occ("APK Signing Block")), relations = mapOf(RelationKind.SIGNATURE_ALG to listOf(SIG), RelationKind.PUBLIC_KEY to listOf(KEY)),
            status = Status.WEAK_NOW, quantum = QuantumStatus.QUANTUM_VULNERABLE,
        ),
        asset(
            CA, AssetType.CERTIFICATE,
            CertificateProps(
                "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6", null,
                "CN=ISRG Root X1,O=Internet Security Research Group,C=US", "CN=ISRG Root X1,O=Internet Security Research Group,C=US",
                Instant.parse("2015-06-04T11:04:38Z"), Instant.parse("2035-06-04T11:04:38Z"), listOf(CertRole.PINNED), CaRole.ROOT, null,
                emptyList(), true, "ISRG Root X1", false, true,
            ),
            listOf(occ("res/xml/network_security_config.xml")), status = Status.QUANTUM_VULNERABLE, quantum = QuantumStatus.QUANTUM_VULNERABLE,
        ),
        asset(
            TLS_DEFAULT, AssetType.PROTOCOL,
            ProtocolProps("tls", "platform", null, "API 24–35: TLS 1.0–1.3", null, null, null, null, null, emptyList(), emptyList(), "platform"),
            listOf(occ("AndroidManifest.xml", usage = Usage.CONFIG)), status = Status.QUANTUM_VULNERABLE, quantum = QuantumStatus.QUANTUM_VULNERABLE,
        ),
        asset(
            TLS_EXPLICIT, AssetType.PROTOCOL,
            ProtocolProps("tls", "platform", listOf("1.2", "1.3"), null, "TLS", listOf("TLS_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"), null, null, null, emptyList(), emptyList(), "platform"),
            listOf(occ("classes.dex")), status = Status.QUANTUM_VULNERABLE, quantum = QuantumStatus.QUANTUM_VULNERABLE,
        ),
    )

    fun inventory(
        assets: List<Asset> = allAssets(),
        level: CoverageLevel = CoverageLevel.FULL,
        notes: List<ComponentNote> = listOf(ComponentNote(OKHTTP.ref, hit("LIB-OKHTTP-OLD", Severity.MEDIUM, ActionOwner.LIBRARY_OWNER))),
        nonDefault: List<String> = emptyList(),
    ): Inventory {
        val sorted = assets.sortedBy { it.bomRef }
        val prov = ArtefactProvenance(SHA, sortedMapOf<String, String>(), listOf(SignerCertRef(SIGNER_SHA, CertRole.APK_SIGNER)), null, "shipped")
        return Inventory(
            subject = ScanSubject("bank-release.apk", SHA, InputKind.APK, Platform.ANDROID, "com.example.bank", "4.2.0", 420, prov, null),
            components = listOf(APP, OKHTTP, NATIVE).sortedBy { it.ref },
            assets = sorted,
            componentNotes = notes,
            coverage = Coverage(level, 9_740, 10_000, if (level == CoverageLevel.FULL) emptyList() else listOf(CoverageSignal("PROTECTOR-NAMED:DexGuard", "", level, emptyList())), emptyList()),
            diagnostics = emptyList(),
            toolInfo = ToolInfo("0.1.0", null, PackRef("cbomatic-default", "2026.12.0", LocalDate.of(2026, 12, 20), LocalDate.of(2027, 6, 20), false), LocalDate.of(2026, 12, 19), LocalDate.of(2026, 12, 1)),
            runInfo = RunInfo(LocalDate.of(2027, 4, 16), sortedMapOf(), nonDefault, null, true, true, 0, emptyList(), emptyList()),
        )
    }

    fun ctx(inv: Inventory = inventory(), configure: (OutputContext) -> OutputContext = { it }): OutputContext = configure(
        OutputContext(
            inventory = inv, appLabel = "Example Bank", product = ProductDeclarations(supplier = "Example Fintech Pvt Ltd", origin = "India"),
            runDate = LocalDate.of(2027, 4, 16), reproducible = true,
        ),
    )
}
