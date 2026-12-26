package dev.cbomatic.analyzers.tls

import dev.cbomatic.analyzers.cert.CertLimits
import dev.cbomatic.analyzers.cert.CertParsing
import dev.cbomatic.analyzers.dex.DexAnalyzer
import dev.cbomatic.analyzers.manifest.ManifestAnalyzer
import dev.cbomatic.analyzers.manifest.ResRef
import dev.cbomatic.analyzers.manifest.XmlElement
import dev.cbomatic.analyzers.tls.TlsTestSupport.PIN_A
import dev.cbomatic.analyzers.tls.TlsTestSupport.PIN_B
import dev.cbomatic.analyzers.tls.TlsTestSupport.PIN_C
import dev.cbomatic.analyzers.tls.TlsTestSupport.RAW_ID
import dev.cbomatic.analyzers.tls.TlsTestSupport.anchors
import dev.cbomatic.analyzers.tls.TlsTestSupport.bool
import dev.cbomatic.analyzers.tls.TlsTestSupport.certs
import dev.cbomatic.analyzers.tls.TlsTestSupport.domain
import dev.cbomatic.analyzers.tls.TlsTestSupport.el
import dev.cbomatic.analyzers.tls.TlsTestSupport.manifests
import dev.cbomatic.analyzers.tls.TlsTestSupport.model
import dev.cbomatic.analyzers.tls.TlsTestSupport.nsc
import dev.cbomatic.analyzers.tls.TlsTestSupport.pin
import dev.cbomatic.analyzers.tls.TlsTestSupport.pinSet
import dev.cbomatic.analyzers.tls.TlsTestSupport.rawCerts
import dev.cbomatic.analyzers.tls.TlsTestSupport.richNsc
import dev.cbomatic.analyzers.tls.TlsTestSupport.run
import dev.cbomatic.analyzers.tls.TlsTestSupport.table
import dev.cbomatic.api.CertRole
import dev.cbomatic.api.CertificateFound
import dev.cbomatic.api.InputFact
import dev.cbomatic.api.PinFound
import dev.cbomatic.api.ProtocolConfigFound
import dev.cbomatic.api.Usage
import dev.cbomatic.fixtures.android.AppSpec
import dev.cbomatic.fixtures.android.FakeContext
import dev.cbomatic.fixtures.android.MapArtifactView
import dev.cbomatic.fixtures.android.AxmlBuilder
import dev.cbomatic.fixtures.android.AabProtoBuilder
import java.time.LocalDate
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** §5.3 NSC parsing: pin-sets, trust anchors, overridePins, debug-overrides, inheritance, configurations, unused files. */
class NscParserTest {
    private fun parser(debuggable: Boolean) = NscParser(false, listOf(TrustAnchor(TrustAnchor.SYSTEM, null, false)), debuggable)

    @Test
    fun `two pin-sets with one expired, user CA with overridePins - correct CONFIG assets`() {
        val r = run(manifests(model(), table("" to richNsc()))).result
        val protos = r.findings.filterIsInstance<ProtocolConfigFound>()
        assertEquals(listOf("base-config", "domain-config[1]", "domain-config[2]"), protos.map { it.loc.symbol })
        assertTrue(protos.all { it.usage == Usage.CONFIG && it.stack == "platform" && it.appliesToStack == "platform" && it.versions == null })
        assertEquals(listOf(emptyList(), listOf("**.api.example.com"), listOf("pay.example.com")), protos.map { it.domains })
        assertEquals(listOf(false, false, true), protos.map { it.overridePins })
        assertTrue(protos.none { it.cleartextPermitted == true })

        val pins = r.findings.filterIsInstance<PinFound>()
        assertEquals(listOf(PIN_A, PIN_B, PIN_C), pins.map { it.base64 })
        assertTrue(pins.all { it.source == "nsc" && it.alg == "sha256" })
        assertEquals(listOf(LocalDate.of(2026, 1, 1), LocalDate.of(2026, 1, 1), LocalDate.of(2028, 6, 30)), pins.map { it.expiration })
        assertEquals(listOf(2, 2, 1), pins.map { it.pinSetSize })
        assertEquals(listOf("**.api.example.com"), pins.first().hosts)
        assertEquals("nsc:default:domain-config[1]", pins.first().pinSetId)
    }

    @Test
    fun `debug-overrides ignored for a non-debuggable app, used for a debuggable one`() {
        val release = parser(debuggable = false).parse(richNsc())
        val debug = parser(debuggable = true).parse(richNsc())
        assertTrue(release.configs.first().anchors.none { it.src == TrustAnchor.USER })
        assertTrue(debug.configs.all { c -> c.anchors.any { it.src == TrustAnchor.USER } })
        // A debug user CA without overridePins does not bypass pins.
        assertFalse(debug.configs[1].overridePins)

        val overriding = nsc(el("debug-overrides", anchors(certs("user", overridePins = true))))
        assertFalse(parser(false).parse(overriding).configs.single().overridePins)
        assertTrue(parser(true).parse(overriding).configs.single().overridePins)
    }

    @Test
    fun `a cleartext domain-config whose domains are all onion hosts is marked onion-only (TRI01-5)`() {
        fun clear(vararg d: XmlElement) = el("domain-config", *d, attrs = listOf(bool("cleartextTrafficPermitted", true)))
        val base = el("base-config", attrs = listOf(bool("cleartextTrafficPermitted", false)))
        val x = nsc(base, clear(domain("onion", sub = true)), clear(domain("abc.onion"), domain("example.com")))
        val protos = run(manifests(model(), table("" to x))).result.findings.filterIsInstance<ProtocolConfigFound>()
        assertEquals(listOf(false, true, false), protos.map { it.cleartextOnionOnly })
        assertEquals(listOf(false, true, true), protos.map { it.cleartextPermitted })
    }

    @Test
    fun `nested domain-config inherits cleartext, anchors and pins from its parent`() {
        val x = nsc(
            el("base-config", attrs = listOf(TlsTestSupport.bool("cleartextTrafficPermitted", true))),
            el(
                "domain-config", domain("Example.COM"), pinSet(null, pin(PIN_A)), anchors(certs("user", true)),
                el("domain-config", domain("inner.example.com")),
                attrs = listOf(TlsTestSupport.bool("cleartextTrafficPermitted", false)),
            ),
        )
        val c = parser(false).parse(x).configs
        assertEquals(listOf("base-config", "domain-config[1]", "domain-config[1]/domain-config[1]"), c.map { it.element })
        assertEquals(listOf(true, false, false), c.map { it.cleartextPermitted })
        assertEquals(listOf("example.com"), c[1].domains)
        assertEquals(c[1].pinSet, c[2].pinSet)
        assertTrue(c[2].overridePins)
        assertNull(c[0].pinSet)
    }

    @Test
    fun `only SHA-256 pins are kept, bad base64 and bad expiration are coded`() {
        val x = nsc(el("domain-config", domain("a.example"), pinSet("not-a-date", pin(PIN_A, "SHA-1"), pin("short"), pin(PIN_B))))
        val doc = parser(false).parse(x)
        assertEquals(listOf(NscPin(PIN_B)), doc.configs[1].pinSet?.pins)
        assertNull(doc.configs[1].pinSet?.expiration)
        assertEquals(listOf(NscParser.BAD_EXPIRATION, NscParser.PIN_BAD, NscParser.PIN_DIGEST), doc.problems)
    }

    @Test
    fun `raw trust anchors - PEM with two certificates and DER, every certificate parsed`() {
        val a = TlsTestSupport.selfSigned("Anchor A")
        val b = TlsTestSupport.selfSigned("Anchor B")
        val x = nsc(el("base-config", anchors(rawCerts(RAW_ID), certs("system"))))
        val pemFile = (TlsTestSupport.pem(a) + TlsTestSupport.pem(b)).toByteArray()
        val r = run(manifests(model(), table("" to x, raw = "ca" to "res/raw/ca.pem")), files = mapOf("res/raw/ca.pem" to pemFile)).result
        val certs = r.findings.filterIsInstance<CertificateFound>()
        assertEquals(setOf(a, b).map { Base64.getEncoder().encodeToString(it) }.toSet(), certs.map { it.derBase64 }.toSet())
        assertTrue(certs.all { it.role == CertRole.TRUST_ANCHOR && it.fileExtension == "pem" && it.loc.file == "res/raw/ca.pem" })

        val limits = CertLimits(64 * 1024, 1000, 20_000)
        assertEquals(2, CertParsing.parse(a + b, limits).certificates.size)
        assertEquals(listOf(CertParsing.TOO_MANY), CertParsing.parse(a + b, limits.copy(certificatesPerEntry = 1)).problems)
        assertEquals(listOf(CertParsing.TOO_LARGE), CertParsing.parse(a, limits.copy(maxCertBytes = 100)).problems)
        // A lying length never allocates from the claimed size: header says 16 MB, file has 8 bytes.
        assertEquals(listOf(CertParsing.MALFORMED), CertParsing.parse(byteArrayOf(0x30, 0x83.toByte(), 0x7f, 0, 0, 1, 2, 3), limits).problems)
        assertEquals(listOf(CertParsing.MALFORMED), CertParsing.parse(a.copyOf(a.size - 1), limits).problems)
        assertEquals(listOf(CertParsing.MALFORMED), CertParsing.parse(a, limits.copy(asn1NodesPerObject = 3)).problems)
    }

    @Test
    fun `every configuration is read, a different one names its qualifiers, an equal one goes into the INFO line`() {
        val base = nsc(el("base-config", attrs = listOf(TlsTestSupport.bool("cleartextTrafficPermitted", false))))
        val weak = nsc(el("base-config", attrs = listOf(TlsTestSupport.bool("cleartextTrafficPermitted", true))))
        val r = run(manifests(model(), table("" to base, "v24" to weak, "night" to base))).result
        val protos = r.findings.filterIsInstance<ProtocolConfigFound>().sortedBy { it.loc.symbol }
        assertEquals(listOf("base-config" to false, "base-config (v24)" to true), protos.map { it.loc.symbol to it.cleartextPermitted })
        assertEquals("res/xml-v24/nsc.xml", protos[1].loc.file)
        val info = r.findings.filterIsInstance<InputFact>().single { it.code == NscFindings.NSC_OTHER_QUALIFIERS }
        assertEquals("other qualifiers: night", info.detail)
    }

    @Test
    fun `unreferenced network-security-config XML gives INFO unused config`() {
        val other = ResRef(TlsTestSupport.OTHER_NSC_ID, "xml", "old_nsc")
        val notNsc = ResRef(TlsTestSupport.OTHER_NSC_ID + 1, "xml", "prefs")
        val t = table("" to nsc(), extraXml = mapOf(other to nsc(), notNsc to el("PreferenceScreen")))
        val facts = run(manifests(model(), t)).result.findings.filterIsInstance<InputFact>().filter { it.code == NscFindings.NSC_UNUSED }
        assertEquals(listOf("unused config @xml/old_nsc"), facts.map { it.detail })
    }

    @Test
    fun `end to end - APK and AAB front ends give the same NSC findings`() {
        val spec = AppSpec(minSdk = 23, targetSdk = 34)
        fun findings(view: MapArtifactView): List<Pair<String?, Boolean?>> {
            val ctx = FakeContext(knowledge = TlsTestSupport.knowledge)
            ctx.run(ManifestAnalyzer(), view)
            ctx.publish(DexAnalyzer.DEX_FACTS, TlsTestSupport.dexFacts())
            val a = TlsAnalyzer()
            val r = a.analyze(a.units(view, ctx).single(), view, ctx)
            return r.findings.filterIsInstance<ProtocolConfigFound>().map { it.loc.symbol to it.cleartextPermitted }.sortedBy { it.first }
        }
        val apk = findings(MapArtifactView.apk(AxmlBuilder.apk(spec).zip.build()))
        val aab = findings(MapArtifactView.aab(AabProtoBuilder.aab(spec, AxmlBuilder.apk(spec).ids).build()))
        assertEquals(listOf("base-config" to false, "base-config (v24)" to true), apk)
        assertEquals(apk, aab)
    }
}
