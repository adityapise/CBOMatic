package dev.cbomatic.engine.attribute

import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.AnalysisOptions
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.InputFact
import dev.cbomatic.api.Knowledge
import dev.cbomatic.api.KnownLibrary
import dev.cbomatic.api.LibraryFound
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.ProductFacts
import dev.cbomatic.api.Purpose
import dev.cbomatic.api.RawFinding

/**
 * The owner of one finding (§5.8). [name] is the app id, library display name, subject prefix, protector or file.
 * [file] is the native file name for a library found in a native library: the merger keys native-library components by
 * (library name, file name) (§5.6, Appendix I #36).
 */
public data class Owner(
    val kind: ComponentKind,
    val name: String,
    val version: String? = null,
    val library: String? = null,
    val file: String? = null,
    /**
     * True only when the place itself says who owns it: a known package prefix, a `nativeLibs` glob, a protector rule,
     * an unidentified native file or a `libs/` jar. A subtree guessed from a Provider, a marker string or a native
     * method name can hold app classes after renaming (C12).
     */
    val certain: Boolean = false,
)

/**
 * The owners of a library scan: the library itself is `SDK_UNDER_ANALYSIS`; what sits in `libs/<name>.jar` is `LIBRARY`,
 * named by [jarNames] (by container: Maven `artifactId`, else the file name without its version) or else its file name.
 */
public data class LibraryOwners(
    val name: String,
    val version: String?,
    val jarNames: Map<String, String>,
    /** Known libraries that are the scanned file itself: their code outside `libs/` is the library's, not a dependency's. */
    val own: List<String> = emptyList(),
)

/** A finding with its owner. */
public data class AttributedFinding(val finding: RawFinding, val owner: Owner)

/** A library seen in the artefact, merged from all its [LibraryFound]s. [subtrees] are dotted packages. */
public data class DetectedLibrary(
    /** Knowledge id, or the Provider name for an unknown structural match. */
    val name: String,
    val display: String,
    val version: String?,
    val kind: ComponentKind,
    val ecosystem: String,
    val subtrees: List<String>,
    /** Found by structure (a Provider subclass); its subtree is always suppressed (§5.8). */
    val structural: Boolean,
    val provides: List<String>,
    val notes: List<String>,
    val markers: List<String>,
    /** Native file name (`libssl.so`) for a library found in a native library; null otherwise (§5.6 component key). */
    val file: String? = null,
)

/** Attribution output: owners per finding (suppressed ones removed), the libraries, and how many were suppressed. */
public data class AttributionResult(
    val findings: List<AttributedFinding>,
    val libraries: List<DetectedLibrary>,
    /** Runtime-determined call sites dropped inside crypto-provider subtrees (§5.1.3; counter `SUPPRESSED_RUNTIME_CALLS`). */
    val suppressedRuntimeCalls: Int,
)

/**
 * The attributor of §5.8 (pipeline: normaliser → **attributor** → merger). For a [OwnerHint.CodePackage] the order is:
 * DEX outside the ART chain → `DYNAMIC_LOAD_CANDIDATE`; `--subject-packages` → `SDK_UNDER_ANALYSIS`; protector class
 * prefixes → `PROTECTOR`; then the longest match among library subtrees (known prefixes and detected subtrees) and app
 * packages → `LIBRARY` or `APP`; otherwise `UNATTRIBUTED`. Configuration findings, script bundles and findings without
 * a hint belong to the app; a [OwnerHint.NativeFile] goes by its file name. Also applies the provider-subtree
 * suppression (§5.1.3) and the cache-key allowlist (§5.1.6).
 * Called by the merger (P16a; P08 owner decision 6).
 */
public class Attributor(private val knowledge: Knowledge) {

    public fun attribute(
        findings: List<RawFinding>, signals: List<CoverageSignal>, product: ProductFacts?, options: AnalysisOptions, library: LibraryOwners? = null,
    ): AttributionResult {
        val own = library?.own.orEmpty().toSet()
        @Suppress("NAME_SHADOWING")
        val findings = findings.map { if (it is LibraryFound) ownProvider(it, own) else it }
        val found = findings.filterIsInstance<LibraryFound>()
        val libraries = libraries(found).map { l ->
            if (library == null || l.name !in own || l.file != null) {
                l
            } else {
                l.copy(kind = ComponentKind.SDK_UNDER_ANALYSIS, display = library.name, version = library.version)
            }
        }
        val offChain = signals.filter { it.code == OFF_CHAIN && it.detail == OFF_CHAIN_DETAIL }.flatMap { it.entries }.toSet()
        val ctx = Scope(libraries, product, options, stringOnlySubtrees(found), library)
        var suppressed = 0
        val out = mutableListOf<AttributedFinding>()
        for (f in findings) {
            val owner = when {
                f is LibraryFound -> libraries.first { it.name == f.name && it.file == nativeFile(f) }.let { Owner(it.kind, it.display, it.version, it.name, it.file) }
                f.loc.file in offChain -> Owner(ComponentKind.DYNAMIC_LOAD_CANDIDATE, f.loc.file)
                else -> ctx.owner(f)
            }
            val providerOwner = owner.kind == ComponentKind.LIBRARY || owner.library in own
            val inProvider = providerOwner && ctx.suppresses(owner.library) || ctx.inUnknownProvider(codeName(f))
            if (f is AlgorithmUse && f.rawAlgorithm == ArgValue.Runtime && inProvider) {
                suppressed++
                continue
            }
            out += AttributedFinding(cacheKey(f), owner)
        }
        return AttributionResult(out, libraries, suppressed)
    }

    /**
     * A `Provider` of an unknown name inside the own classes of a scanned crypto library (BouncyCastle's
     * `BCFIPS_FIXED_RNG`) is that library, not a second one.
     */
    private fun ownProvider(f: LibraryFound, own: Set<String>): LibraryFound {
        val hint = codeName(f) ?: return f
        if (known(f.name) != null || f.loc.file.startsWith(LIBS) || !f.markers.all { it.startsWith(STRUCTURAL) }) return f
        val lib = knowledge.enabledLibraries.firstOrNull { l ->
            l.name in own && l.suppressRuntimeCalls && l.packagePrefixes.any { under(hint, it.trimEnd('.')) }
        } ?: return f
        return f.copy(name = lib.name, version = null)
    }

    /**
     * Subtrees known only from marker strings (a Tink type URL, a BC version string). §5.8 gives LIBRARY to known prefixes
     * and structural matches; a string alone shows that the library is used (the component is still reported), so the
     * code that holds it never becomes LIBRARY: the zoo's `zoo.cases` with a Tink type URL stays APP, and an R8 build
     * whose cases are merged into a top-level class `e` stays UNATTRIBUTED (FIX04).
     */
    private fun stringOnlySubtrees(found: List<LibraryFound>): Set<String> =
        found.filter { codeName(it) != null }.groupBy { codeName(it) }
            .filterValues { fs -> fs.all { f -> f.markers.isNotEmpty() && f.markers.all { it.startsWith(STRING_MARKER) } } }
            .keys.filterNotNull().toSet()

    private inner class Scope(
        libraries: List<DetectedLibrary>,
        private val product: ProductFacts?,
        options: AnalysisOptions,
        private val stringOnly: Set<String>,
        private val scanned: LibraryOwners?,
    ) {
        private val subjects = options.subjectPackages.map { it.trimEnd('.') }.filter { it.isNotEmpty() }
        private val app = product?.appPackages.orEmpty().map { it.trimEnd('.') }

        /**
         * Library subtrees: every enabled knowledge prefix plus every detected subtree, except the subtree of a Provider
         * subclass whose name is no known library: a JCA Provider name (`AESProvider`, `LinuxPRNG`) is never an owner
         * (TRI01-7); that code gets the owner it would have without the Provider.
         */
        private val librarySubtrees: List<Pair<String, String>> =
            (knowledge.enabledLibraries.flatMap { l -> l.packagePrefixes.map { it.trimEnd('.') to l.name } } +
                libraries.filterNot { it.structural && known(it.name) == null }.flatMap { l -> l.subtrees.map { it to l.name } }).distinct()

        /** Subtrees of Provider subclasses with an unknown name: still suppressed like a crypto provider (§5.8), never an owner. */
        private val unknownProviderSubtrees = libraries.filter { it.structural && known(it.name) == null }.flatMap { it.subtrees }.distinct()

        fun inUnknownProvider(hint: String?): Boolean = hint != null && unknownProviderSubtrees.any { under(hint, it) }
        private val knownPrefixes = knowledge.enabledLibraries.flatMap { l -> l.packagePrefixes.map { it.trimEnd('.') } }.toSet()
        private val byName = libraries.groupBy { it.name }
        private val suppressing = libraries.filter { l -> l.structural || known(l.name)?.suppressRuntimeCalls == true }.map { it.name }.toSet()

        fun suppresses(library: String?): Boolean = library != null && library in suppressing

        fun owner(f: RawFinding): Owner {
            if (f is InputFact) return unplaced(f)
            return when (val hint = f.componentHint) {
                null, is OwnerHint.Config, is OwnerHint.ScriptBundle -> unplaced(f)
                is OwnerHint.NativeFile -> nativeOwner(hint.path)
                is OwnerHint.CodePackage -> codeOwner(f, hint.name)
            }
        }

        /** No place in compiled or native code: the app, or in a library scan the file that holds it. */
        private fun unplaced(f: RawFinding): Owner = if (scanned == null) appOwner() else scannedOwner(f, scanned)

        private fun codeOwner(f: RawFinding, hint: String): Owner {
            subjects.firstOrNull { under(hint, it) }?.let { return Owner(ComponentKind.SDK_UNDER_ANALYSIS, it) }
            knowledge.protectors.firstOrNull { p -> p.classPrefixes.any { hint.startsWith(it) } }?.let { return Owner(ComponentKind.PROTECTOR, it.name, certain = true) }
            val appPkg = app.filter { under(hint, it) }.maxByOrNull { it.length }
            val lib = librarySubtrees.filter { under(hint, it.first) && !(it.first in stringOnly && it.first !in knownPrefixes) }
                .maxByOrNull { it.first.length }
            return when {
                lib != null && scanned != null && lib.second in scanned.own -> {
                    val by = scannedOwner(f, scanned)
                    if (by.kind == ComponentKind.LIBRARY) by else by.copy(library = lib.second)
                }
                lib != null && (appPkg == null || lib.first.length > appPkg.length) ->
                    libraryOwner(lib.second, certain = known(lib.second)?.packagePrefixes.orEmpty().any { under(hint, it.trimEnd('.')) })
                appPkg != null -> appOwner()
                scanned != null -> scannedOwner(f, scanned)
                else -> Owner(ComponentKind.UNATTRIBUTED, "")
            }
        }

        /** By where the finding sits: a bundled `libs` jar, or the library under analysis itself. */
        private fun scannedOwner(f: RawFinding, lib: LibraryOwners): Owner {
            val container = f.loc.file.substringBefore("!/", "")
            if (!container.startsWith(LIBS)) return Owner(ComponentKind.SDK_UNDER_ANALYSIS, lib.name, lib.version)
            // `:analyzers` names all bundled jars together, so that two of them never share a name.
            return Owner(ComponentKind.LIBRARY, lib.jarNames[container] ?: container.removePrefix(LIBS), certain = true)
        }

        private fun appOwner() = Owner(ComponentKind.APP, product?.appId ?: "")

        /** The library [name]; in native file [file] when given (that copy's version), else its first detection. */
        private fun libraryOwner(name: String, file: String? = null, certain: Boolean): Owner {
            val all = byName[name].orEmpty()
            val d = all.firstOrNull { it.file == file } ?: all.firstOrNull()
            val k = known(name)
            return Owner(d?.kind ?: k?.kind ?: ComponentKind.LIBRARY, d?.display ?: k?.display ?: name, d?.version, name, file, certain)
        }

        /** A native-library path hint: knowledge `nativeLibs` globs, then protector globs; otherwise its own `NATIVE_LIB`. */
        private fun nativeOwner(path: String): Owner {
            val file = path.substringAfterLast('/')
            knowledge.enabledLibraries.firstOrNull { l -> l.nativeLibs.any { glob(it).matches(file) } }?.let { return libraryOwner(it.name, file, certain = true) }
            knowledge.protectors.firstOrNull { p -> p.nativeLibs.any { glob(it).matches(file) } }?.let { return Owner(ComponentKind.PROTECTOR, it.name, certain = true) }
            return Owner(ComponentKind.NATIVE_LIB, file, certain = true)
        }
    }

    private fun known(name: String): KnownLibrary? = knowledge.enabledLibraries.firstOrNull { it.name == name }

    /**
     * Merges [LibraryFound]s by name, native ones by (name, file name) (§5.6, Appendix I #36): ABI and config-split copies
     * of one file merge, the same library in two different files stays two. Maven metadata versions win over string and
     * constant versions.
     */
    private fun libraries(found: List<LibraryFound>): List<DetectedLibrary> =
        found.groupBy { LibKey(it.name, nativeFile(it)) }.toSortedMap(LIB_KEY_ORDER).map { (key, fs) -> library(key, fs) }

    private fun library(key: LibKey, fs: List<LibraryFound>): DetectedLibrary {
        val name = key.name
        val k = known(name)
        val ordered = fs.sortedWith(compareBy<LibraryFound>({ f -> if (f.markers.any { m -> METADATA.any { m.startsWith(it) } }) 0 else 1 }, { it.loc.file }))
        return DetectedLibrary(
            name = name,
            display = k?.display ?: name,
            version = ordered.firstNotNullOfOrNull { it.version },
            kind = k?.kind ?: fs.first().kind,
            ecosystem = k?.ecosystem ?: fs.first().ecosystem,
            subtrees = fs.mapNotNull { codeName(it) }.sorted().distinct(),
            structural = fs.any { f -> f.markers.any { it.startsWith(STRUCTURAL) } },
            provides = fs.flatMap { it.provides }.sorted().distinct(),
            notes = fs.flatMap { it.notes }.sorted().distinct(),
            markers = fs.flatMap { it.markers }.sorted().distinct(),
            file = key.file,
        )
    }

    /** Grouping key of [libraries]: knowledge name and, for native libraries, the file name. */
    private data class LibKey(val name: String, val file: String?)

    /** §5.1.6: a digest in an allowlisted class is a cache key (with its reason), unless flow already gave a purpose. */
    private fun cacheKey(f: RawFinding): RawFinding {
        if (f !is AlgorithmUse || f.sinkApi != DIGEST_API || (f.purpose != null && f.purpose != Purpose.UNKNOWN)) return f
        val cls = f.loc.symbol?.substringBefore("->")?.removePrefix("L")?.removeSuffix(";")?.replace('/', '.')
        val hit = knowledge.hashAllowlist.firstOrNull { a -> listOfNotNull(cls, codeName(f)).any { it.startsWith(a.classPrefix) } } ?: return f
        return f.copy(purpose = Purpose.CACHE_KEY, params = (f.params + (PURPOSE_REASON to ArgValue.Const(hit.reason))).toSortedMap())
    }

    public companion object {
        private const val LIBS = "libs/"

        /** Diagnostic counter for [AttributionResult.suppressedRuntimeCalls] (P08 owner decision 5). */
        public const val SUPPRESSED_RUNTIME_CALLS: String = "SUPPRESSED_RUNTIME_CALLS"

        /** Param holding the allowlist reason of a cache-key digest. */
        public const val PURPOSE_REASON: String = "purposeReason"

        /**
         * Signal of DEX outside the ART chain (`DexAnalyzer.OFF_CHAIN` / `OFF_CHAIN_DETAIL` in `:analyzers`): A.15
         * `DYNAMIC-LOAD` with this detail. Loader-call `DYNAMIC-LOAD` signals name the calling DEX and do not count.
         */
        private const val OFF_CHAIN = "DYNAMIC-LOAD"
        private const val OFF_CHAIN_DETAIL = "DEX outside the ART chain"

        /** Marker prefix of a Provider-subclass detection (`LibraryDetector.STRUCTURAL` in `:analyzers`). */
        private const val STRUCTURAL = "provider:"

        /** Marker prefix of a string detection (`LibraryDetector.STRING_MARKER` in `:analyzers`). */
        private const val STRING_MARKER = "string:"

        /** Maven metadata markers (`LibraryVersions` in `:analyzers`). */
        private val METADATA = listOf("pom:", "version-file:")
        private const val DIGEST_API = "MessageDigest.getInstance"
        private val LIB_KEY_ORDER: Comparator<LibKey> = compareBy<LibKey> { it.name }.thenBy(nullsFirst()) { it.file }
        private const val NATIVE = "native"

        /** The class or package of a finding in compiled code; null for every other kind of place. */
        private fun codeName(f: RawFinding): String? = (f.componentHint as? OwnerHint.CodePackage)?.name

        /** The file name of a native-ecosystem [LibraryFound] found in a library file; null otherwise (§5.6 key). */
        internal fun nativeFile(f: LibraryFound): String? =
            (f.componentHint as? OwnerHint.NativeFile)?.takeIf { f.ecosystem == NATIVE }?.path?.substringAfterLast('/')

        /** True if dotted class or package [hint] is [pkg] or inside it. */
        internal fun under(hint: String, pkg: String): Boolean = hint == pkg || hint.startsWith("$pkg.")

        /** A file-name glob: `*` is any run of characters except `/`; everything else is literal. */
        internal fun glob(g: String): Regex = Regex(g.split('*').joinToString("[^/]*") { Regex.escape(it) })
    }
}
