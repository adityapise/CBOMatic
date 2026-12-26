package dev.cbomatic.analyzers.tls

import dev.cbomatic.analyzers.dex.DexAnalyzer
import dev.cbomatic.analyzers.dex.DexFacts
import dev.cbomatic.analyzers.dex.StringStats
import dev.cbomatic.analyzers.manifest.AttrValue
import dev.cbomatic.analyzers.manifest.ManifestAnalyzer
import dev.cbomatic.analyzers.manifest.ManifestData
import dev.cbomatic.analyzers.manifest.ManifestFacts
import dev.cbomatic.analyzers.manifest.ManifestSet
import dev.cbomatic.analyzers.manifest.ResRef
import dev.cbomatic.analyzers.manifest.ResolvedFile
import dev.cbomatic.analyzers.manifest.ResolvedXml
import dev.cbomatic.analyzers.manifest.ResourceTable
import dev.cbomatic.analyzers.manifest.XmlAttr
import dev.cbomatic.analyzers.manifest.XmlElement
import dev.cbomatic.analyzers.native.FingerprintHit
import dev.cbomatic.analyzers.native.NativeAnalyzer
import dev.cbomatic.analyzers.native.NativeLibFact
import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.Knowledge
import dev.cbomatic.api.ProtocolConfigFound
import dev.cbomatic.engine.knowledge.KnowledgeLoader
import dev.cbomatic.fixtures.android.FakeContext
import dev.cbomatic.fixtures.android.MapArtifactView
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.Date
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

/** Builders for TLS analyzer tests: NSC trees in the neutral [XmlElement] form, a fake resource table, facts. */
object TlsTestSupport {
    val knowledge: Knowledge by lazy { KnowledgeLoader.bundled() }

    const val NSC_ID = 0x7f020000
    const val RAW_ID = 0x7f030000
    const val OTHER_NSC_ID = 0x7f020001
    val NSC_REF = ResRef(NSC_ID, "xml", "network_security_config")
    const val PIN_A = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    const val PIN_B = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA="
    const val PIN_C = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA="

    fun el(name: String, vararg kids: XmlElement, attrs: List<XmlAttr> = emptyList(), text: String = ""): XmlElement =
        XmlElement(name, attrs, kids.toList(), text)

    fun str(name: String, v: String) = XmlAttr(name, 0, AttrValue.Str(v))
    fun bool(name: String, v: Boolean) = XmlAttr(name, 0, AttrValue.Bool(v))
    fun ref(name: String, id: Int) = XmlAttr(name, 0, AttrValue.Ref(id))

    fun certs(src: String, overridePins: Boolean? = null) =
        el("certificates", attrs = listOfNotNull(str("src", src), overridePins?.let { bool("overridePins", it) }))

    fun rawCerts(id: Int) = el("certificates", attrs = listOf(ref("src", id)))
    fun anchors(vararg c: XmlElement) = el("trust-anchors", *c)
    fun pin(b64: String, digest: String = "SHA-256") = el("pin", attrs = listOf(str("digest", digest)), text = b64)
    fun pinSet(expiration: String?, vararg pins: XmlElement) = el("pin-set", *pins, attrs = listOfNotNull(expiration?.let { str("expiration", it) }))
    fun domain(name: String, sub: Boolean = false) = el("domain", attrs = if (sub) listOf(bool("includeSubdomains", true)) else emptyList(), text = name)
    fun nsc(vararg kids: XmlElement) = el(NscParser.ROOT, *kids)

    /** The acceptance-criterion NSC: two pin-sets (one expired), a user CA with overridePins, debug-overrides. */
    fun richNsc(): XmlElement = nsc(
        el("base-config", anchors(certs("system")), attrs = listOf(bool("cleartextTrafficPermitted", false))),
        el("domain-config", domain("api.example.com", sub = true), pinSet("2026-01-01", pin(PIN_A), pin(PIN_B))),
        el("domain-config", domain("pay.example.com"), pinSet("2028-06-30", pin(PIN_C)), anchors(certs("system"), certs("user", overridePins = true))),
        el("debug-overrides", anchors(certs("user"))),
    )

    class FakeTable(
        private val xml: Map<Int, List<ResolvedXml>>,
        private val files: Map<Int, List<ResolvedFile>> = emptyMap(),
        private val names: Map<Int, ResRef> = emptyMap(),
    ) : ResourceTable {
        override fun resolveXml(ref: ResRef): List<ResolvedXml> = xml[ref.id].orEmpty()
        override fun resolveFile(ref: ResRef): List<ResolvedFile> = files[ref.id].orEmpty()
        override fun name(id: Int): ResRef? = names[id]
        override fun strings(): Sequence<Pair<String, String>> = emptySequence()
        override fun poolStrings(): Sequence<String> = emptySequence()
        override fun xmlResources(): List<ResRef> = names.values.filter { it.type == "xml" }.sortedBy { it.name }
    }

    fun model(
        minSdk: Int? = 24, targetSdk: Int? = 34, debuggable: Boolean = false, usesCleartext: Boolean? = null, nsc: ResRef? = NSC_REF,
        permissions: List<String> = listOf(NscFindings.INTERNET),
    ) = ManifestData(
        "com.example.bank", 1, "1.0", minSdk, targetSdk, debuggable, usesCleartext, true, null, nsc, null, emptyList(), emptyList(),
        permissions.sorted(), null, false,
    )

    fun manifests(model: ManifestData, table: ResourceTable?): ManifestSet =
        ManifestSet(mapOf("" to ManifestFacts("", "AndroidManifest.xml", model, table, "00")), "")

    /** One NSC resource with [configs] (qualifiers → tree), each at `res/xml[-q]/nsc.xml`. */
    fun table(vararg configs: Pair<String, XmlElement>, extraXml: Map<ResRef, XmlElement> = emptyMap(), raw: Pair<String, String>? = null): FakeTable {
        val resolved = configs.map { (q, x) -> ResolvedXml(q, if (q.isEmpty()) "res/xml/nsc.xml" else "res/xml-$q/nsc.xml", x) }
        val xml = mutableMapOf(NSC_ID to resolved)
        val names = mutableMapOf(NSC_ID to NSC_REF)
        extraXml.forEach { (r, x) -> xml[r.id] = listOf(ResolvedXml("", "res/xml/${r.name}.xml", x)); names[r.id] = r }
        val files = mutableMapOf<Int, List<ResolvedFile>>()
        raw?.let { (name, path) -> files[RAW_ID] = listOf(ResolvedFile("", path)); names[RAW_ID] = ResRef(RAW_ID, "raw", name) }
        return FakeTable(xml, files, names)
    }

    fun dexFacts(
        httpClients: Set<String> = setOf("okhttp3"), conscrypt: Boolean = false, classes: Set<String> = emptySet(),
        tls: List<ProtocolConfigFound> = emptyList(),
    ) = DexFacts(
        "classes.dex", false, classes.toSortedSet(), emptyList(), httpClients.toSortedSet(), conscrypt, 1000, 0, StringStats(0, 0), 0, 0, 10, 0,
        false, tls,
    )

    fun nativeLib(entry: String, framework: String? = null, vararg hits: FingerprintHit) =
        NativeLibFact(entry, entry.substringAfterLast('/'), entry.split('/').getOrNull(1), 100, framework, true, 100, hits.toList())

    class Run(val result: AnalyzerResult, val ctx: FakeContext)

    /** Publishes the given facts as the earlier phases would, then runs the TLS analyzer's single unit. */
    fun run(
        manifests: ManifestSet?, dex: List<DexFacts> = listOf(dexFacts()), native: List<NativeLibFact> = emptyList(),
        files: Map<String, ByteArray> = emptyMap(),
    ): Run {
        val ctx = FakeContext(knowledge = knowledge)
        manifests?.let { ctx.publish(ManifestAnalyzer.MANIFESTS, it) }
        dex.forEach { ctx.publish(DexAnalyzer.DEX_FACTS, it) }
        native.forEach { ctx.publish(NativeAnalyzer.NATIVE_LIBS, it) }
        val view = MapArtifactView(InputKind.APK, mapOf("" to mapOf("AndroidManifest.xml" to ByteArray(4)) + files))
        val a = TlsAnalyzer()
        val unit = a.units(view, ctx).single()
        return Run(a.analyze(unit, view, ctx), ctx)
    }

    /** A self-signed EC P-256 certificate (DER) for raw trust-anchor tests. */
    fun selfSigned(cn: String): ByteArray {
        val kp = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val name = X500Name("CN=$cn")
        val builder = JcaX509v3CertificateBuilder(name, BigInteger.ONE, Date(0), Date(4_000_000_000_000), name, kp.public)
        return builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(kp.private)).encoded
    }

    fun pem(der: ByteArray): String =
        "-----BEGIN CERTIFICATE-----\n" + Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(der) + "\n-----END CERTIFICATE-----\n"
}
