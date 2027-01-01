package dev.cbomatic.engine.policy

import dev.cbomatic.api.AlgFlag
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.AnalysisOptions
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.Asset
import dev.cbomatic.api.CaRole
import dev.cbomatic.api.CertRole
import dev.cbomatic.api.CertificateFound
import dev.cbomatic.api.CodeFinding
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.LibraryFound
import dev.cbomatic.api.Location
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.PinDbCert
import dev.cbomatic.api.PinDbResult
import dev.cbomatic.api.PinFound
import dev.cbomatic.api.ProductFacts
import dev.cbomatic.api.ProtocolConfigFound
import dev.cbomatic.api.Purpose
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.Usage
import dev.cbomatic.engine.attribute.Attributor
import dev.cbomatic.engine.attribute.ownerHint
import dev.cbomatic.engine.knowledge.KnowledgeLoader
import dev.cbomatic.engine.merge.MergeOptions
import dev.cbomatic.engine.merge.MergeResult
import dev.cbomatic.engine.merge.MergeSubject
import dev.cbomatic.engine.merge.Merger
import dev.cbomatic.engine.normalise.Normaliser
import dev.cbomatic.engine.normalise.Registry
import dev.cbomatic.engine.config.EngineDefaults
import dev.cbomatic.engine.supplement.Supplement
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.time.LocalDate
import java.util.Base64
import java.util.Date
import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.DERBitString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.Extensions
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x509.Time
import org.bouncycastle.asn1.x509.V3TBSCertificateGenerator
import org.bouncycastle.asn1.ASN1ObjectIdentifier

/** Shared builders for the P16a merger and policy tests: raw findings, certificates, the test pack, one-call runs. */
object Fx {
    val knowledge = KnowledgeLoader.bundled()
    val normaliser = Normaliser(Registry.bundled(), EngineDefaults.bundled().settings().thresholds.android)
    val pack: LoadedPack = RuleYamlLoader.load(resource("/pack16a/test-pack.yaml"), "test-pack.yaml", custom = false)
    val asOf: LocalDate = LocalDate.parse("2027-04-16")
    val product = ProductFacts("com.example.app", null, "1.0", 1, 24, 35, false, false, listOf("com.example.app"))
    val subject = MergeSubject("com.example.app", "1.0", "app.apk")
    val defaults = PolicyDefaults.bundled()
    val compiledAppCode = InventoryPipeline.compiledAppCode(knowledge.frameworks)

    fun resource(path: String): ByteArray = requireNotNull(Fx::class.java.getResourceAsStream(path)).use { it.readBytes() }

    fun options(subjectPackages: List<String> = emptyList(), subjectOnly: Boolean = false) =
        AnalysisOptions(subjectPackages, subjectOnly, false, "unknown", null)

    /** A DEX call site in class [cls]. */
    fun call(
        cls: String,
        alg: String,
        api: String = "Cipher.getInstance",
        params: Map<String, String> = emptyMap(),
        flags: List<AlgFlag> = emptyList(),
        offset: Long = 4,
        usage: Usage = Usage.CALLED,
        provider: String? = null,
        purpose: Purpose? = null,
    ) = AlgorithmUse(
        Location("classes.dex", "L${cls.replace('.', '/')};->m()V", offset), ownerHint(cls), usage, Confidence.HIGH, "dex", api, ArgValue.Const(alg),
        provider?.let { ArgValue.Const(it) }, params.mapValues { ArgValue.Const(it.value) as ArgValue }.toSortedMap(), flags.sorted(), purpose,
    )

    fun lib(name: String, hint: String?, version: String? = null, ecosystem: String = "android", file: String = "classes.dex") =
        LibraryFound(Location(file, null, null), ownerHint(hint), Usage.CAPABILITY, Confidence.HIGH, "dex", name, version, ecosystem, ComponentKind.LIBRARY, emptyList(), emptyList(), emptyList())

    /** A TLS configuration: platform default when [versions] is null. */
    fun tls(
        stack: String = "platform",
        versions: List<String>? = null,
        groups: List<String>? = null,
        cleartext: Boolean? = null,
        hint: OwnerHint? = OwnerHint.Config("manifest"),
        file: String = "res/xml/nsc.xml",
        usage: Usage = Usage.CONFIG,
        minExplicit: String? = null,
    ) = ProtocolConfigFound(
        Location(file, "domain-config", null), hint, usage, Confidence.HIGH, "tls", versions, null, null, groups, stack, cleartext, null, emptyList(),
        minExplicitVersion = minExplicit,
    )

    fun trustAll(cls: String, stack: String = "platform") =
        CodeFinding(Location("classes.dex", "L${cls.replace('.', '/')};", null), ownerHint(cls), Usage.CALLED, Confidence.HIGH, "dex", "TRUST_ALL", stack)

    fun cert(der: ByteArray, role: CertRole = CertRole.EMBEDDED, file: String = "assets/ca.pem", analyzer: String = "material", hint: String? = null) =
        CertificateFound(Location(file, null, 0), hint?.let { if (it == "signing") OwnerHint.Config(it) else ownerHint(it) }, Usage.CONFIG, Confidence.HIGH, analyzer, Base64.getEncoder().encodeToString(der), role, "pem")

    fun pin(base64: String, match: PinDbCert?, expiration: LocalDate? = null, setSize: Int = 2) = PinFound(
        Location("res/xml/nsc.xml", "domain-config", null), OwnerHint.Config("manifest"), Usage.CONFIG, Confidence.HIGH, "tls", "sha256", base64, listOf("example.com"),
        "nsc", expiration, "nsc:default:domain-config", setSize, PinDbResult(match, if (match == null) "pinned key unknown" else "pinned: ${match.label}"),
    )

    fun caKey(curve: String? = "P-256", alg: String = "EC", size: Int? = 256) = PinDbCert(
        certSha256 = "a".repeat(64), label = "Example Root CA", subject = "CN=Example Root CA", issuer = "CN=Example Root CA",
        notBefore = Instant.parse("2020-01-01T00:00:00Z"), notAfter = Instant.parse("2040-01-01T00:00:00Z"), caRole = CaRole.ROOT,
        stores = listOf("chrome", "mozilla"), inPublicRootStore = true, expired = false, keyAlg = alg, curve = curve, keySize = size, spkiSha256 = "b".repeat(64),
    )

    // ---- certificates (DER built with Bouncy Castle ASN.1; the signature is not real: nothing verifies it) -----------

    fun rsaKeySpki(bits: Int): ByteArray = KeyPairGenerator.getInstance("RSA").apply { initialize(bits) }.generateKeyPair().public.encoded

    fun ecKeySpki(curve: String = "secp256r1"): ByteArray =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair().public.encoded

    fun certificate(
        spki: ByteArray,
        cn: String = "Example",
        issuerCn: String = cn,
        notAfter: Instant = Instant.parse("2030-01-01T00:00:00Z"),
        ca: Boolean = false,
        sigOid: String = "1.2.840.113549.1.1.11",
    ): ByteArray {
        val g = V3TBSCertificateGenerator()
        g.setSerialNumber(ASN1Integer(BigInteger.valueOf(42)))
        g.setSignature(AlgorithmIdentifier(ASN1ObjectIdentifier(sigOid)))
        g.setIssuer(X500Name("CN=$issuerCn"))
        g.setSubject(X500Name("CN=$cn"))
        g.setStartDate(Time(Date.from(Instant.parse("2020-01-01T00:00:00Z"))))
        g.setEndDate(Time(Date.from(notAfter)))
        g.setSubjectPublicKeyInfo(SubjectPublicKeyInfo.getInstance(spki))
        if (ca) g.setExtensions(Extensions(Extension(Extension.basicConstraints, true, BasicConstraints(true).encoded)))
        val tbs = g.generateTBSCertificate()
        val v = ASN1EncodableVector()
        v.add(tbs)
        v.add(AlgorithmIdentifier(ASN1ObjectIdentifier(sigOid)))
        v.add(DERBitString(ByteArray(16)))
        return DERSequence(v).encoded
    }

    // ---- runs ---------------------------------------------------------------------------------------------------

    fun merge(
        findings: List<RawFinding>,
        options: AnalysisOptions = options(),
        includeCapabilities: Boolean = false,
        maxOccurrences: Int = 1000,
    ): MergeResult {
        val attribution = Attributor(knowledge).attribute(findings, emptyList(), product, options)
        val mo = MergeOptions(maxOccurrences, defaults.cronetPqDefaultFromChromium, includeCapabilities, options.subjectOnly && options.subjectPackages.isNotEmpty(), compiledAppCode, allPlacesSeen = true)
        return Merger(normaliser, mo).merge(attribution, product, subject)
    }

    fun pipeline(pack: LoadedPack = Fx.pack) = InventoryPipeline(knowledge, normaliser, pack, defaults, 1000)

    fun run(
        findings: List<RawFinding>,
        asOf: LocalDate = Fx.asOf,
        options: AnalysisOptions = options(),
        pinDbDate: LocalDate? = null,
        supplement: Supplement? = null,
        pack: LoadedPack = Fx.pack,
    ): PipelineOutput = pipeline(pack).run(PipelineInput(findings, emptyList(), product, options, subject, asOf, pinDbDate, supplement))

    fun List<Asset>.named(prefix: String): Asset = single { it.bomRef.startsWith(prefix) }

    fun Asset.hitIds(): List<String> = ruleHits.map { it.ruleId }
}
