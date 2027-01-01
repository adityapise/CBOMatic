package dev.cbomatic.analyzers.tls

import dev.cbomatic.analyzers.library.LibraryCode
import dev.cbomatic.analyzers.library.LibraryFacts
import dev.cbomatic.api.CodeFinding
import dev.cbomatic.analyzers.cert.CertLimits
import dev.cbomatic.analyzers.dex.DexAnalyzer
import dev.cbomatic.analyzers.dex.LibraryVersions
import dev.cbomatic.analyzers.dex.TlsCodeDetector
import dev.cbomatic.analyzers.dex.TlsHierarchy
import dev.cbomatic.analyzers.manifest.ManifestAnalyzer
import dev.cbomatic.analyzers.native.NativeAnalyzer
import dev.cbomatic.analyzers.pin.PinLookup
import dev.cbomatic.api.AnalysisContext
import dev.cbomatic.api.Analyzer
import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.CodeMeanings
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.FactKey
import dev.cbomatic.api.InputFact
import dev.cbomatic.api.Location
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.Platform
import dev.cbomatic.api.ProtocolConfigFound
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.Usage
import dev.cbomatic.api.WorkUnit

/** TLS facts for the coverage level and the summary (P15, P19): stacks, NSC pin count, and whether pins count as "pinned". */
public data class TlsFacts(val stacks: TlsStacks, val nscPins: Int, val pinsCredited: Boolean)

/**
 * NSC and TLS stacks (§5.3, §3.3 item 12 part 1). Runs after the manifest, DEX and native analyzers and reads their
 * facts; one work unit per input.
 * - NSC of the base manifest on every configuration, or the A.19 defaults when there is none ([NscFindings]).
 * - The DEX `javax.net.ssl` findings handed over in `DexFacts.tlsConfigs`, emitted with the resolved Java stack and
 *   `minExplicitVersion` from [OldProtocols] (P12); the TRUST_ALL / HOSTNAME_ALL code findings of `DexFacts.tlsCode`
 *   on the same stack.
 * - One protocol finding per bundled native TLS library copy (`bundled:<lib>@<ver>`) and one for Flutter (`dart`).
 * - Flutter or .NET present: the fixed §5.3 NSC scope note (M0 F11) as a coverage note.
 * - NSC pins with no platform-stack HTTP client in DEX: `PINS_NOT_CREDITED` (INFO); the summary does not call them "pinned".
 * Never states a TLS version for the platform stack (NFR-9): versions stay null, with the A.19 range text.
 */
public class TlsAnalyzer : Analyzer {
    override val id: String = ID
    override val version: Int = 1
    override val platforms: Set<Platform> = setOf(Platform.ANDROID)
    override val requires: Set<FactKey<*>> = setOf(ManifestAnalyzer.MANIFESTS, DexAnalyzer.DEX_FACTS, NativeAnalyzer.NATIVE_LIBS, LibraryFacts.KEY)
    override val produces: Set<FactKey<*>> = setOf(TLS_FACTS)

    override fun accepts(a: ArtifactView): Boolean = a.kind.isAndroidApp || a.kind.isLibrary

    override fun units(a: ArtifactView, ctx: AnalysisContext): List<WorkUnit> {
        val entries = a.entries().filter { it.path == ManifestAnalyzer.manifestPath(it.container) } + conscryptMeta(a.entries())
        return listOf(WorkUnit(id, UNIT, entries, entries.sumOf { it.size }))
    }

    override fun analyze(unit: WorkUnit, a: ArtifactView, ctx: AnalysisContext): AnalyzerResult {
        val base = ctx.fact(ManifestAnalyzer.MANIFESTS)?.baseFacts
        val dex = ctx.facts(DexAnalyzer.DEX_FACTS)
        val native = ctx.facts(NativeAnalyzer.NATIVE_LIBS)
        val entries = a.entries()
        val conscryptVersion = LibraryVersions.findings(conscryptMeta(entries), ctx.knowledge) { e -> a.bytes(e, minOf(e.size, ctx.limits.maxEntryBytes)) }
            .firstOrNull { it.name == CONSCRYPT }?.version
        val own = ctx.knowledge.enabledLibraries.filter { it.name == CONSCRYPT || it.name == FLUTTER }.flatMap { it.nativeLibs }
        val conscryptJni = ctx.knowledge.enabledLibraries.filter { it.name == CONSCRYPT }.flatMap { it.nativeLibs }
        val stacks = TlsStacks.resolve(dex, native, entries, own, conscryptVersion, conscryptJni)
        val defaults = PlatformDefaults(ctx.thresholds.nsc)
        val range = defaults.platformRange(base?.model?.minSdk, base?.model?.targetSdk)

        val findings = mutableListOf<RawFinding>()
        val old = OldProtocols(ctx.knowledge.tlsContextNames)
        dex.flatMap { it.tlsConfigs }.forEach { f ->
            val platformDefault = f.versions == null && f.sslContextName == null && stacks.javaStack == TlsStacks.PLATFORM
            var explicit = old.forEnabled(f.versions)
            f.sslContextName?.let { name ->
                when (val r = old.forContextName(name, base?.model?.minSdk)) {
                    is OldProtocols.Result.Old -> explicit = r.explicit
                    is OldProtocols.Result.Unavailable ->
                        findings += InputFact(f.loc, f.componentHint, f.usage, f.confidence, ID, SSL_CONTEXT_UNAVAILABLE, "SSLContext \"$name\": ${r.note}")
                    OldProtocols.Result.None -> Unit
                }
            }
            findings += f.copy(
                stack = stacks.javaStack, platformRange = if (platformDefault) range else null,
                // A lowering context name is its own asset: the protocols it enables (owner decision 19 Dec 2026).
                versions = f.versions ?: explicit?.enabled,
                minExplicitVersion = explicit?.version, minExplicitScope = explicit?.scope,
            )
        }
        // Risky TLS code (P12): judged per DEX file, kept against the hierarchy of every DEX file, attached to the protocol
        // asset of the Java stack (§7.1 code findings).
        val hierarchy = TlsHierarchy.of(dex.map { it.supertypes })
        val subclasses = dex.flatMap { f -> TlsCodeDetector.allowAllSubclasses(f.entry, f.definedClasses, hierarchy, if (f.offChain) Usage.CAPABILITY else Usage.CALLED) }
        TlsCodeDetector.resolve(dex.flatMap { it.tlsCode }, hierarchy, subclasses).forEach { c -> findings += c.copy(stack = stacks.javaStack) }
        // A subclass found by the hierarchy is located at its DEX file; in a library that is the jar, so name the class entry.
        ctx.fact(LibraryFacts.KEY)?.let { lib -> findings.replaceAll { if (it is CodeFinding) LibraryCode.relocate(it, lib.classes) else it } }
        var nscPins = 0
        val diagnostics = mutableListOf<AnalyzerDiagnostic>()
        val signals = mutableListOf<CoverageSignal>()
        if (base != null) {
            val limits = CertLimits(ctx.limits.maxCertBytes, ctx.objectLimits.certificatesPerEntry, ctx.budgets.asn1NodesPerObject)
            val byPath = entries.filter { it.container == base.container }.associateBy { it.path }
            val io = object : NscIo {
                override fun entry(path: String): EntryRef? = byPath[path]
                override fun bytes(e: EntryRef): ByteArray? {
                    val max = minOf(ctx.limits.maxEntryBytes, ctx.budgets.materialBytesPerEntry)
                    return if (e.size > max) null else a.bytes(e, max)
                }
                override fun log(code: String, entry: String) = ctx.log.record(code, entry)
            }
            val nsc = NscFindings(base, defaults, range, limits, io).build()
            findings += PinLookup.resolveAll(nsc.findings, ctx.asOf)
            nscPins = nsc.pinCount
            // The diagnostic counts as a failed unit; the signal says in the reports what is missing.
            listOfNotNull(NscFindings.NOT_READ.takeIf { nsc.notRead }, NscFindings.CLEARTEXT_UNRESOLVED.takeIf { nsc.cleartextUnknown }).forEach { code ->
                diagnostics += AnalyzerDiagnostic(ID, code, DiagnosticStatus.FAILED, listOf(base.manifestEntry))
                signals += CoverageSignal(code, CodeMeanings.of(code).meaning, CoverageLevel.REDUCED, listOf(base.manifestEntry))
            }
        }
        stacks.bundled.forEach { b ->
            findings += stackFinding(Location(b.entry, null, null), b.path, b.stack)
        }
        stacks.dart?.let { entry -> findings += stackFinding(Location(entry, null, null), pathOf(entries, entry), TlsStacks.DART) }

        val scoped = listOfNotNull(stacks.dart, base?.manifestEntry?.takeIf { stacks.dotnet })
        if (stacks.dart != null || stacks.dotnet) signals += CoverageSignal(NSC_SCOPE, NSC_SCOPE_NOTE, null, scoped.sorted().distinct())
        val credited = stacks.platformClients.isNotEmpty()
        if (nscPins > 0 && !credited) {
            findings += InputFact(
                Location(base?.manifestEntry ?: "", null, null), NscFindings.HINT, Usage.CONFIG, Confidence.HIGH, ID, PINS_NOT_CREDITED, PINS_NOT_CREDITED_NOTE,
            )
        }
        ctx.publish(TLS_FACTS, TlsFacts(stacks, nscPins, nscPins > 0 && credited))
        return AnalyzerResult(findings.sortedWith(ORDER), signals, diagnostics)
    }

    /** A protocol finding for a TLS stack the app bundles: versions unknown statically, so all lists stay null. */
    private fun stackFinding(loc: Location, hint: String, stack: String): ProtocolConfigFound =
        ProtocolConfigFound(loc, OwnerHint.NativeFile(hint), Usage.CAPABILITY, Confidence.MEDIUM, ID, null, null, null, null, stack, null, null, emptyList())

    private fun pathOf(entries: List<EntryRef>, display: String): String = entries.firstOrNull { it.display == display }?.path ?: display

    private fun conscryptMeta(all: List<EntryRef>): List<EntryRef> = LibraryVersions.entries(all).filter { CONSCRYPT_GROUP in it.path }

    public companion object {
        public const val ID: String = "tls"
        public const val UNIT: String = "tls"
        public val TLS_FACTS: FactKey<TlsFacts> = FactKey("tlsFacts", TlsFacts::class)
        public const val NSC_SCOPE: String = "NSC-STACK-SCOPE"

        /** §5.3 stack scope text (M0 F11), fixed. */
        public const val NSC_SCOPE_NOTE: String = "NSC pins apply only to platform HTTP stacks (OkHttp, HttpsURLConnection, cronet_http). " +
            "Dart `dart:io` traffic ignores the NSC; its pinning and trust settings are not analysed."
        /** INFO: a context name the app's whole device range does not register (`SSLv3` with minSdk ≥ 26; A.16). */
        public const val SSL_CONTEXT_UNAVAILABLE: String = "SSL_CONTEXT_UNAVAILABLE"
        public const val PINS_NOT_CREDITED: String = "PINS_NOT_CREDITED"
        public const val PINS_NOT_CREDITED_NOTE: String = "NSC pins present, but no platform-stack HTTP client found in DEX; not counted as pinned"
        private const val CONSCRYPT = "conscrypt"
        private const val CONSCRYPT_GROUP = "org.conscrypt"
        private const val FLUTTER = "flutter"
        private val ORDER: Comparator<RawFinding> = compareBy<RawFinding>({ it.loc.file }, { it.loc.symbol ?: "" }, { it.loc.offset ?: -1 }, { it::class.simpleName })
            .thenBy { (it as? ProtocolConfigFound)?.stack ?: "" }.thenBy { it.toString() }
    }
}
