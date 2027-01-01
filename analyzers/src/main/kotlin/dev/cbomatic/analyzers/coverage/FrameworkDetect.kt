package dev.cbomatic.analyzers.coverage

import dev.cbomatic.api.CodeEntry
import dev.cbomatic.api.DotnetStoreEntry
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.Framework
import dev.cbomatic.api.FrameworkData
import dev.cbomatic.api.PathGlob

/**
 * Cross-platform frameworks and their code-bearing entries (§5.7, A.16 `frameworks.yaml`, M0-11). A framework is
 * detected by a marker file, by a class of its runtime, or by code of its own. A Hermes bundle under `assets/` or
 * `res/raw/` is React Native code whatever its name: its magic decides ([magicCandidates]). JavaScript in `assets/www/` alone does
 * not make an app a Cordova app: it is code of no known framework. Per-ABI copies of one code entry count once, the
 * largest ([oncePerAbi]).
 */
public object FrameworkDetect {
    /** [code]: one entry per code file after [oncePerAbi], sorted by entry; [codePaths] every matched copy (display). */
    public class Result(public val frameworks: List<Framework>, public val code: List<CodeEntry>, public val codePaths: Set<String>)

    /** A .NET store entry to confirm by magic before it counts ([storeHasMagic] reads it). */
    public class StoreCandidate(public val entry: EntryRef, public val layout: DotnetStoreEntry)

    /** .NET store candidates of [entries]: entries whose layout needs a magic check, and discrete assemblies. */
    public fun storeCandidates(entries: List<EntryRef>, data: FrameworkData): List<StoreCandidate> {
        val layouts = data.dotnetAssemblyStore?.entries.orEmpty().map { PathGlob(it.glob) to it }
        return entries.mapNotNull { e -> layouts.firstOrNull { it.first.matches(e.path) }?.let { StoreCandidate(e, it.second) } }
    }

    /**
     * Entries whose first [HERMES_MAGIC_BYTES] bytes must be read: under `assets/` or `res/raw/`, long enough to hold the
     * magic, and matched by no code glob that counts without a marker.
     */
    public fun magicCandidates(entries: List<EntryRef>, data: FrameworkData): List<EntryRef> {
        val globs = data.frameworks.filterNot { it.codeRequiresMarker }.flatMap { it.codeEntries }.map(::PathGlob)
        return entries.filter { e ->
            e.size >= HERMES_MAGIC_BYTES && MAGIC_FOLDERS.any { e.path.startsWith(it) } && globs.none { it.matches(e.path) }
        }
    }

    /**
     * [classes] are the names (`a.b.C`) of the classes the DEX files define. [storeHasMagic] answers for every
     * [StoreCandidate] whose layout is not discrete and [isHermes] for every [magicCandidates] entry (the caller reads
     * the bytes).
     */
    public fun detect(
        entries: List<EntryRef>, classes: Set<String>, data: FrameworkData, storeHasMagic: (StoreCandidate) -> Boolean,
        isHermes: (EntryRef) -> Boolean,
    ): Result {
        val found = sortedSetOf<Framework>()
        val code = mutableListOf<Pair<EntryRef, Framework?>>()
        for (rule in data.frameworks) {
            val markers = rule.markers.map(::PathGlob)
            val marked = entries.any { e -> markers.any { it.matches(e.path) } } ||
                rule.classMarkers.any { prefix -> classes.any { it.startsWith(prefix) } }
            if (marked) found += rule.framework
            if (rule.codeRequiresMarker && !marked) continue
            val label = rule.framework.takeIf { marked || !rule.labelRequiresMarker }
            val globs = rule.codeEntries.map(::PathGlob)
            entries.filter { e -> globs.any { it.matches(e.path) } }.forEach { code += it to label }
        }
        storeCandidates(entries, data).forEach { c ->
            if (c.layout.container == DotnetStoreEntry.DISCRETE || storeHasMagic(c)) code += c.entry to Framework.DOTNET
        }
        val byName = code.mapTo(HashSet()) { it.first.display }
        magicCandidates(entries, data).filter { it.display !in byName && isHermes(it) }.forEach { code += it to Framework.RN }
        val distinct = code.distinctBy { it.first.display }
        found += distinct.mapNotNull { it.second }
        val labels = distinct.toMap()
        val counted = oncePerAbi(distinct.map { it.first }).map { e -> CodeEntry(e.display, e.size, labels[e]) }
        return Result(found.toList(), counted.sortedBy { it.entry }, distinct.map { it.first.display }.toSortedSet())
    }

    /**
     * The files that [detect] counts as React Native code, sorted by name, without the DEX classes, which are not known
     * before the units run. One case differs: where only a class names Capacitor, [detect] counts a Hermes file named
     * `.js` under `assets/public/` as Capacitor code, and it is listed here.
     */
    public fun reactNativeCode(entries: List<EntryRef>, data: FrameworkData, isHermes: (EntryRef) -> Boolean): List<EntryRef> {
        val counted = detect(entries, emptySet(), data, { false }, isHermes).code
            .filter { it.framework == Framework.RN }.mapTo(HashSet()) { it.entry }
        return entries.filter { it.display in counted }.distinctBy { it.display }.sortedBy { it.display }
    }

    /** The length of the Hermes magic. */
    public const val HERMES_MAGIC_BYTES: Int = 8
    private val MAGIC_FOLDERS = listOf("assets/", "res/raw/")

    /** ABI folder and file-name tokens (`arm64-v8a` in `lib/`, `arm64_v8a` in .NET store names). */
    private val ABIS = setOf("arm64-v8a", "armeabi-v7a", "armeabi", "x86", "x86_64", "mips", "mips64", "riscv64", "arm64_v8a", "armeabi_v7a")
    private val LIB = Regex("^lib/([^/]+)/(.+)$")
    private const val ABI_TOKEN = "<abi>"

    /**
     * A.15: copies of one code entry under different `lib/<abi>/` folders (also across config splits and with the ABI in
     * the file name, as .NET 9 stores) count once, using the largest copy; ties by entry. Other entries count each.
     */
    public fun oncePerAbi(entries: List<EntryRef>): List<EntryRef> =
        entries.groupBy(::abiKey).values.map { same -> same.sortedWith(compareByDescending<EntryRef> { it.size }.thenBy { it.display }).first() }
            .sortedBy { it.display }

    private fun abiKey(e: EntryRef): String {
        val lib = LIB.matchEntire(e.path)
        val name = e.path.substringAfterLast('/')
        val normalised = name.split('.').joinToString(".") { if (it in ABIS) ABI_TOKEN else it }
        return when {
            lib != null && lib.groupValues[1] in ABIS -> "lib/$ABI_TOKEN/" + lib.groupValues[2].substringBeforeLast('/', "").let { if (it.isEmpty()) "" else "$it/" } + normalised
            normalised != name -> "abi:" + e.path.substringBeforeLast('/', "") + "/" + normalised
            else -> "entry:" + e.display
        }
    }
}
