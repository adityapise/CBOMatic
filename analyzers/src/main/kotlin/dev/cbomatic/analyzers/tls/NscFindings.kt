package dev.cbomatic.analyzers.tls

import dev.cbomatic.analyzers.cert.CertLimits
import dev.cbomatic.analyzers.cert.CertParsing
import dev.cbomatic.analyzers.manifest.ManifestFacts
import dev.cbomatic.analyzers.manifest.ResRef
import dev.cbomatic.analyzers.manifest.ResolvedXml
import dev.cbomatic.analyzers.manifest.ResourceTable
import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.CertRole
import dev.cbomatic.api.CertificateFound
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.InputFact
import dev.cbomatic.api.Location
import dev.cbomatic.api.PinFound
import dev.cbomatic.api.ProtocolConfigFound
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.Usage
import java.io.IOException
import java.util.Base64
import java.util.Locale

/** Reads files of the base container for [NscFindings]: entries by path, bytes under the limits, a diagnostic log. */
public interface NscIo {
    public fun entry(path: String): EntryRef?
    public fun bytes(e: EntryRef): ByteArray?
    public fun log(code: String, entry: String)
}

/** Everything NSC-derived for the app's base manifest (§5.3, A.19): CONFIG findings, pins, trust-anchor certificates, INFO facts. */
public class NscResult(public val findings: List<RawFinding>, public val pinCount: Int)

/**
 * Builds the NSC findings of one manifest. Every NSC-derived protocol finding has `stack` and `appliesToStack` =
 * `platform` and the A.19 [platformRange]; versions and cipher suites stay null (platform default, never "TLS 1.3").
 * Rules run on every configuration of the NSC resource (M0-02); a configuration whose content equals the default
 * configuration's adds no findings of its own and is listed in the `NSC_OTHER_QUALIFIERS` INFO fact.
 */
public class NscFindings(
    private val facts: ManifestFacts,
    private val defaults: PlatformDefaults,
    private val platformRange: String,
    private val certLimits: CertLimits,
    private val io: NscIo,
) {
    private val model = facts.model
    private val out = mutableListOf<RawFinding>()
    private var pins = 0

    public fun build(): NscResult {
        val ref = model.networkSecurityConfig
        val res = facts.resources
        val configs = if (ref != null && res != null) resolve(res, ref) else emptyList()
        val clear = defaults.cleartext(model.minSdk, model.targetSdk, model.usesCleartextTraffic, nscPresent = configs.isNotEmpty())
        if (configs.isEmpty()) {
            if (INTERNET in model.permissions) {
                noNsc(clear.permitted)
                if (!clear.permitted) olderDevices(clear, facts.manifestEntry)
            }
        } else {
            nsc(configs, clear)
        }
        if (res != null) unused(res, ref)
        return NscResult(out, pins)
    }

    private fun resolve(res: ResourceTable, ref: ResRef): List<ResolvedXml> = try {
        res.resolveXml(ref).also { if (it.isEmpty()) io.log(UNRESOLVED, facts.manifestEntry) }
    } catch (e: RuntimeException) {
        // Front ends throw MalformedResourceException / ParseLimitException (unchecked) on a bad NSC file.
        io.log(MALFORMED, facts.manifestEntry)
        emptyList()
    }

    /** No NSC: one platform configuration from the A.19 defaults, only if the app may use the network at all. */
    private fun noNsc(cleartext: Boolean) {
        out += protocol(Location(facts.manifestEntry, "application", null), cleartext, null, emptyList())
    }

    private fun nsc(configs: List<ResolvedXml>, clear: CleartextDefault) {
        val anchors = listOf(TrustAnchor(TrustAnchor.SYSTEM, null, false)) +
            if (defaults.userCaTrustedByDefault(model.targetSdk)) listOf(TrustAnchor(TrustAnchor.USER, null, false)) else emptyList()
        val parser = NscParser(clear.permitted, anchors, model.debuggable)
        val docs = configs.map { it to parser.parse(it.xml) }
        val defaultContent = docs.first().second.content()
        val quiet = mutableListOf<String>()
        docs.forEachIndexed { i, (x, doc) ->
            val shown = display(x.path)
            doc.problems.forEach { io.log(it, shown) }
            if (i > 0 && doc.content() == defaultContent) {
                quiet += x.qualifiers
                return@forEachIndexed
            }
            emit(x, doc, shown)
            val baseSetsCleartext = x.xml.child("base-config")?.plainAttr("cleartextTrafficPermitted") != null
            if (!baseSetsCleartext && !clear.permitted) olderDevices(clear, shown)
        }
        if (quiet.isNotEmpty()) {
            out += info(display(configs.first().path), NSC_OTHER_QUALIFIERS, "other qualifiers: ${quiet.sorted().joinToString(", ")}")
        }
    }

    private fun emit(x: ResolvedXml, doc: NscDocument, shown: String) {
        val suffix = if (x.qualifiers.isEmpty()) "" else " (${x.qualifiers})"
        for (c in doc.configs) {
            val loc = Location(shown, c.element + suffix, null)
            out += protocol(loc, c.cleartextPermitted, c.overridePins, c.domains, onionOnly = c.domains.isNotEmpty() && c.domains.all(::isOnion))
            val set = c.pinSet ?: continue
            for (p in set.pins) {
                pins++
                out += PinFound(
                    loc, HINT, Usage.CONFIG, Confidence.HIGH, TlsAnalyzer.ID, SHA256, p.base64, c.domains, SOURCE, set.expiration,
                    "nsc:${x.qualifiers.ifEmpty { "default" }}:${c.element}", set.pins.size,
                )
            }
        }
        val raw = doc.configs.flatMap { it.anchors }.mapNotNull { it.rawId }.distinct().sorted()
        raw.forEach { id -> rawCerts(id, x.qualifiers) }
    }

    private fun protocol(loc: Location, cleartext: Boolean, overridePins: Boolean?, domains: List<String>, onionOnly: Boolean = false) = ProtocolConfigFound(
        loc, HINT, Usage.CONFIG, Confidence.HIGH, TlsAnalyzer.ID, null, null, null, null, TlsStacks.PLATFORM, cleartext, overridePins,
        domains, platformRange, TlsStacks.PLATFORM, cleartextOnionOnly = onionOnly,
    )

    /** A Tor onion host or the whole `.onion` space (`onion` with includeSubdomains is `**.onion`; TRI01-5). */
    private fun isOnion(domain: String): Boolean = domain.removePrefix("**.").let { it == ONION || it.endsWith(".$ONION") }

    /** `<certificates src="@raw/…">`: every certificate of the file (PEM or DER, several per file). */
    private fun rawCerts(id: Int, qualifiers: String) {
        val res = facts.resources ?: return
        val ref = res.name(id) ?: return io.log(RAW_UNRESOLVED, facts.manifestEntry)
        val files = res.resolveFile(ref)
        val file = files.firstOrNull { it.qualifiers == qualifiers } ?: files.firstOrNull() ?: return io.log(RAW_UNRESOLVED, facts.manifestEntry)
        val e = io.entry(file.path) ?: return io.log(RAW_UNRESOLVED, display(file.path))
        val bytes = io.bytes(e) ?: return io.log(RAW_TOO_LARGE, e.display)
        val parsed = CertParsing.parse(bytes, certLimits)
        parsed.problems.forEach { io.log(it, e.display) }
        val ext = file.path.substringAfterLast('/').substringAfterLast('.', "").lowercase(Locale.ROOT).ifEmpty { null }
        parsed.certificates.forEach { der ->
            out += CertificateFound(
                Location(e.display, ref.toString(), null), HINT, Usage.CONFIG, Confidence.HIGH, TlsAnalyzer.ID,
                Base64.getEncoder().encodeToString(der), CertRole.TRUST_ANCHOR, ext,
            )
        }
    }

    /** targetSdk ≥ 28 with minSdk ≤ 27: the cleartext-off default does not hold on older devices (A.19, INFO). */
    private fun olderDevices(clear: CleartextDefault, shown: String) {
        val r = clear.permittedOnOlderDevices ?: return
        out += info(shown, CLEARTEXT_DEFAULT_OLD_DEVICES, "cleartext permitted by default on API ${r.first}–${r.last} devices")
    }

    /** XML resources with root `<network-security-config>` that the manifest does not reference. */
    private fun unused(res: ResourceTable, ref: ResRef?) {
        for (r in res.xmlResources()) {
            if (r.id == ref?.id) continue
            val first = try {
                res.resolveXml(r).firstOrNull()
            } catch (e: RuntimeException) {
                null // not readable as XML: never an NSC for the platform either
            } catch (e: IOException) {
                null
            } ?: continue
            if (first.xml.name == NscParser.ROOT) out += info(display(first.path), NSC_UNUSED, "unused config $r")
        }
    }

    private fun info(file: String, code: String, detail: String) =
        InputFact(Location(file, null, null), HINT, Usage.CONFIG, Confidence.HIGH, TlsAnalyzer.ID, code, detail)

    private fun display(path: String): String = EntryRef(facts.container, path, 0, 0, 0, 0).display

    public companion object {
        public const val HINT: String = "manifest"
        public const val SOURCE: String = "nsc"
        public const val SHA256: String = "sha256"
        private const val ONION = "onion"
        public const val INTERNET: String = "android.permission.INTERNET"
        public const val NSC_UNUSED: String = "NSC_UNUSED"
        public const val NSC_OTHER_QUALIFIERS: String = "NSC_OTHER_QUALIFIERS"
        public const val CLEARTEXT_DEFAULT_OLD_DEVICES: String = "CLEARTEXT_DEFAULT_OLD_DEVICES"
        public const val UNRESOLVED: String = "NSC-UNRESOLVED"
        public const val MALFORMED: String = "NSC-MALFORMED"
        public const val RAW_UNRESOLVED: String = "NSC-RAW-UNRESOLVED"
        public const val RAW_TOO_LARGE: String = "NSC-RAW-TOO-LARGE"
    }
}
