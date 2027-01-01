package dev.cbomatic.analyzers.dex

import dev.cbomatic.analyzers.dex.sinks.Args
import dev.cbomatic.analyzers.dex.sinks.Attribution
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.KnownLibrary
import dev.cbomatic.api.Knowledge
import dev.cbomatic.api.LibraryFound
import dev.cbomatic.api.Location
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.Usage

/**
 * Library detection from one DEX file (§5.1.7, §5.8) that survives renaming:
 * - structure: a `java.security.Provider` subclass whose constructor passes a constant name marks its package subtree
 *   as library `<name>` (the knowledge id when a `providerNames` entry matches);
 * - marker strings: knowledge `strings` in `const-string` values (Tink type URLs, the BC info string);
 * - native method names: knowledge `nativeMethods` (Conscrypt `NativeCrypto`);
 * - known package prefixes with classes defined here; versions from knowledge version constants.
 * The [LibraryFound.componentHint] is the package subtree (dotted, no trailing dot); the attributor resolves it.
 * Findings carrying [STRUCTURAL] come from structure and always get the provider-subtree suppression.
 */
public class LibraryDetector(private val knowledge: Knowledge) {
    /** The marker strings the indexer must record (every enabled library's `strings`). */
    public val markers: List<String> = knowledge.enabledLibraries.flatMap { it.strings }.distinct().sorted()

    public fun findings(index: DexIndex): List<LibraryFound> =
        (prefixLibraries(index) + providers(index) + markerLibraries(index) + nativeLibraries(index))
            .groupBy { it.name to it.componentHint }.values.map(::merge)
            .map { f -> if (f.version != null) f else f.copy(version = constantVersion(index, f.name)) }
            .sortedWith(compareBy<LibraryFound>({ it.name }, { (it.componentHint as? OwnerHint.CodePackage)?.name ?: "" }))

    /** Known package prefixes with at least one class defined in this file; one finding per prefix. */
    private fun prefixLibraries(index: DexIndex): List<LibraryFound> = knowledge.enabledLibraries.flatMap { lib ->
        lib.packagePrefixes.filter { p -> index.classes.keys.any { DexFactsBuilder.dotted(it).startsWith(p) } }
            .map { p -> found(Location(index.entry, null, null), p.removeSuffix("."), lib, lib.name, null, listOf("$PACKAGE_MARKER:$p")) }
    }

    /** A knowledge version constant (`okhttp3.OkHttp.VERSION`) from `static_values` of this file. */
    private fun constantVersion(index: DexIndex, name: String): String? {
        val constant = knowledge.enabledLibraries.firstOrNull { it.name == name }?.version?.constant ?: return null
        val type = "L" + constant.substringBeforeLast('.').replace('.', '/') + ";"
        return index.staticConstants.firstOrNull { it.classType == type && it.name == constant.substringAfterLast('.') && it.type == STRING_TYPE }?.value
    }

    /** The constant name, version and info a Provider subclass passes to `Provider.<init>` (§5.8). */
    public fun providers(index: DexIndex): List<LibraryFound> = index.classes.values.filter { it.superType == PROVIDER }.mapNotNull { c ->
        val site = index.callSites.firstOrNull {
            it.ownerType == PROVIDER && it.methodName == "<init>" && it.kind == InvokeKind.DIRECT && it.location.symbol?.startsWith("${c.type}-><init>(") == true
        } ?: return@mapNotNull null
        val name = Args.text(site.resolvedArgs.getOrNull(1)) ?: return@mapNotNull null
        val info = Args.text(site.resolvedArgs.getOrNull(3))
        val lib = knowledge.enabledLibraries.firstOrNull { name in it.providerNames }
        val version = lib?.let { l -> info?.let { version(l, listOf(it)) } } ?: versionArg(site.descriptor, site.resolvedArgs.getOrNull(2))
        found(site.location, subtree(c.type), lib, lib?.name ?: name, version, listOf("$STRUCTURAL:$name"))
    }

    private fun markerLibraries(index: DexIndex): List<LibraryFound> = knowledge.enabledLibraries.filter { it.strings.isNotEmpty() }.flatMap { lib ->
        val hits = index.markerStrings.filter { m -> lib.strings.any { it in m.value } }
        if (hits.isEmpty()) return@flatMap emptyList()
        val version = version(lib, hits.map { it.value })
        val markers = lib.strings.filter { s -> hits.any { s in it.value } }.map { "$STRING_MARKER:$it" }
        subtrees(hits.map { it.classType }).map { found(Location(index.entry, null, null), it, lib, lib.name, version, markers) }
    }

    private fun nativeLibraries(index: DexIndex): List<LibraryFound> = knowledge.enabledLibraries.filter { it.nativeMethods.isNotEmpty() }.flatMap { lib ->
        val hits = index.nativeMethods.filter { it.name in lib.nativeMethods }
        // One name alone is too weak: ask for two distinct names, or all of a shorter list.
        if (hits.map { it.name }.distinct().size < minOf(MIN_NATIVE_NAMES, lib.nativeMethods.size)) return@flatMap emptyList()
        val markers = hits.map { "$NATIVE_MARKER:${it.name}" }.distinct()
        subtrees(hits.map { it.classType }).map { found(Location(index.entry, null, null), it, lib, lib.name, null, markers) }
    }

    private fun found(loc: Location, hint: String, lib: KnownLibrary?, name: String, version: String?, markers: List<String>) = LibraryFound(
        loc, OwnerHint.CodePackage(hint), Usage.CAPABILITY, Confidence.HIGH, ANALYZER, name, version, lib?.ecosystem ?: ANDROID, lib?.kind ?: ComponentKind.LIBRARY,
        lib?.provides.orEmpty().sorted().distinct(), lib?.notes.orEmpty().sorted().distinct(), markers.sorted().distinct(),
    )

    private fun merge(same: List<LibraryFound>): LibraryFound {
        val first = same.minWith(compareBy<LibraryFound>({ it.loc.file }, { it.loc.symbol ?: "" }, { it.loc.offset ?: -1 }))
        return first.copy(version = same.firstNotNullOfOrNull { it.version }, markers = same.flatMap { it.markers }.sorted().distinct())
    }

    public companion object {
        public const val ANALYZER: String = "dex"

        /** Marker prefix of a structural (Provider subclass) detection; the attributor suppresses its subtree. */
        public const val STRUCTURAL: String = "provider"
        public const val STRING_MARKER: String = "string"
        public const val NATIVE_MARKER: String = "native"
        public const val PACKAGE_MARKER: String = "package"
        private const val STRING_TYPE = "Ljava/lang/String;"
        private const val PROVIDER = "Ljava/security/Provider;"
        private const val ANDROID = "android"
        private const val MIN_NATIVE_NAMES = 2
        private const val MIN_COMMON_SEGMENTS = 2

        /** Version from the knowledge regex (group 1) on the first matching value, in sorted order. */
        internal fun version(lib: KnownLibrary, values: List<String>): String? {
            val regex = lib.version?.string?.let(::Regex) ?: return null
            return values.sorted().firstNotNullOfOrNull { regex.find(it)?.groupValues?.getOrNull(1) }
        }

        /** The version argument of `Provider(String, double, String)` or `Provider(String, String, String)`. */
        internal fun versionArg(descriptor: String, v: ArgValue?): String? {
            val text = Args.text(v) ?: return null
            return if (descriptor.startsWith("(Ljava/lang/String;D")) text.toLongOrNull()?.let { Double.fromBits(it).toString() } else text
        }

        /** The dotted package of [type] after synthetic normalisation; the class itself when it has no package. */
        internal fun subtree(type: String): String {
            val cls = Attribution.hint("$type->x()V") ?: DexFactsBuilder.dotted(type)
            return if ('.' in cls) cls.substringBeforeLast('.') else cls
        }

        /**
         * The common package of [types]; when they share fewer than two segments (flattened or repackaged names), each
         * class's own package, so app code next to them is not swept into the subtree.
         */
        internal fun subtrees(types: List<String>): List<String> {
            val packages = types.map(::subtree).distinct().sorted()
            val parts = packages.map { it.split('.') }
            val common = parts.reduce { acc, p -> acc.zip(p).takeWhile { (a, b) -> a == b }.map { it.first } }
            return if (common.size < MIN_COMMON_SEGMENTS) packages else listOf(common.joinToString("."))
        }
    }
}
