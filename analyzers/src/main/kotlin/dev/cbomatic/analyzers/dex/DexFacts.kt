package dev.cbomatic.analyzers.dex

import dev.cbomatic.analyzers.coverage.ObfuscationFacts
import dev.cbomatic.analyzers.dex.sinks.Attribution
import dev.cbomatic.api.CodeLoader
import dev.cbomatic.api.LoaderSite
import dev.cbomatic.api.ProtocolConfigFound
import kotlin.math.ln

/** A `java.security.Provider` subclass with its superclass chain up to `java.security.Provider` (dotted names). */
public data class ProviderInfo(val className: String, val superChain: List<String>)

/** Strings of at least `string-stats-min-length` characters, and how many of them are high-entropy. */
public data class StringStats(val longStrings: Int, val highEntropy: Int)

/**
 * The small per-file record other analyzers read (A.1; field rules: owner decision P06a). Class names are dotted
 * (`com.x.Foo$1`).
 */
public data class DexFacts(
    val entry: String,
    /** Outside the ART chain: owner `DYNAMIC_LOAD_CANDIDATE`, usage CAPABILITY (§5.1.2). */
    val offChain: Boolean,
    val definedClasses: Set<String>,
    val providerSubclasses: List<ProviderInfo>,
    /** `okhttp3`, `HttpsURLConnection`, `cronet`. */
    val httpClients: Set<String>,
    val conscryptInstalled: Boolean,
    val codeBytes: Long,
    /** CALLED findings outside known-prefix and structural library subtrees of this file (P08 owner decision 7). */
    val calledOccurrencesNonLibrary: Int,
    val stringStats: StringStats,
    val decryptorMaxSites: Int,
    val reflectionSites: Int,
    val methodCount: Int,
    val debuggableHints: Boolean,
    /**
     * `SSLContext.getInstance` and protocol / cipher-suite setter findings of this file. They are not emitted by the DEX
     * unit: the TLS analyzer emits them with the stack it resolves from every DEX file and native library (P11a owner
     * decision: hand-off via fact).
     */
    val tlsConfigs: List<ProtocolConfigFound> = emptyList(),
    /**
     * TRUST_ALL / HOSTNAME_ALL candidates ([TlsCodeDetector]); the TLS analyzer keeps those whose class is a trust
     * manager / verifier in the hierarchy of every DEX file and emits them with the resolved stack (P12).
     */
    val tlsCode: List<TlsCodeCandidate> = emptyList(),
    /** Direct supertypes (superclass, then interfaces) of every class defined here, dotted; merged by the TLS analyzer. */
    val supertypes: Map<String, List<String>> = emptyMap(),
    /** `DexClassLoader` / `InMemoryDexClassLoader` constructor calls (A.15 protector and dynamic-load signals). */
    val dexLoaderCalls: Int = 0,
    /** Obfuscation counts of non-library code (cut item 13); null when not computed. */
    val obfuscation: ObfuscationFacts? = null,
    /** `protectors.yaml` marker strings found in this file's string pool, sorted (P15: a match only adds a name). */
    val protectorStrings: List<String> = emptyList(),
    /** Methods that construct a class loader (C07): distinct, those that lower the level first, at most 1,000. */
    val loaderSites: List<LoaderSite> = emptyList(),
    /** All of them, listed or not. */
    val loaderSiteCount: Int = 0,
    /** Of [loaderSiteCount], the note-only ones. */
    val loaderNoteCount: Int = 0,
    /**
     * Loader calls inside outline helpers when the input has other DEX files, whose callers can be there. They are not
     * in [loaderSites] and its counts: [OutlineCallers] adds them from every file's [outlineCalls].
     */
    val openLoaders: List<OpenLoader> = emptyList(),
    /** Calls in this file of outline methods that are open here or defined in another file; distinct. */
    val outlineCalls: List<OutlineCall> = emptyList(),
    /** Calls may be missing from [outlineCalls]: over the cap, or a damaged call site. */
    val outlineCallsCut: Boolean = false,
)

public object DexFactsBuilder {
    private const val PROVIDER = "Ljava/security/Provider;"
    private const val STRING = "Ljava/lang/String;"
    private val LOADERS: Map<String, CodeLoader> = CodeLoader.entries.associateBy { "Ldalvik/system/${it.name};" }
    private const val MAX_LOADER_SITES = 1000
    private const val MAX_METHOD_CHARS = 200
    private const val MAX_OUTLINE_CALLS = 10_000

    /** The two loaders A.15 names for `ENCRYPTED-CODE-SUSPECTED` and `PROTECTOR-GENERIC`. */
    private val DEX_LOADERS = setOf("Ldalvik/system/DexClassLoader;", "Ldalvik/system/InMemoryDexClassLoader;")
    private val REFLECTION = setOf(
        "Ljava/lang/Class;->forName", "Ljava/lang/Class;->getDeclaredMethod", "Ljava/lang/Class;->getMethod",
        "Ljava/lang/reflect/Method;->invoke",
    )

    public fun build(
        index: DexIndex, offChain: Boolean, entropyBits: Double, minLength: Int, libraryPrefixes: List<String> = emptyList(),
        /** The input has no other DEX file, so every caller of a method of this one is seen here. */
        soleDex: Boolean = false,
        /** An `invoke-custom` call site could not be read. */
        damagedCallSites: Boolean = false,
    ): DexFacts {
        val found = loaderSites(index, libraryPrefixes, soleDex)
        val loaders = found.closed
        val (calls, callsCut) = if (soleDex) emptyList<OutlineCall>() to false else outlineCalls(index, libraryPrefixes, found.open)
        val providers = index.classes.keys.filter { PROVIDER in index.superclassChain(it) }.sorted().map { t ->
            val chain = index.superclassChain(t)
            ProviderInfo(dotted(t), chain.take(chain.indexOf(PROVIDER) + 1).map(::dotted))
        }
        val referenced = index.referencedTypes.toSet() + index.callSites.map { it.ownerType }
        val http = buildSet {
            if (referenced.any { it.startsWith("Lokhttp3/") }) add("okhttp3")
            if ("Ljavax/net/ssl/HttpsURLConnection;" in referenced) add("HttpsURLConnection")
            if (referenced.any { it.startsWith("Lorg/chromium/net/") }) add("cronet")
        }
        val long = index.strings.filter { it.length >= minLength }
        // String decryptors: a static method of this file taking arguments and returning String, called from many sites.
        val decryptor = index.callSites
            .filter { it.kind == InvokeKind.STATIC && it.ownerType in index.classes && it.descriptor.endsWith(")$STRING") && !it.descriptor.startsWith("()") }
            .groupingBy { "${it.ownerType}->${it.methodName}${it.descriptor}" }.eachCount().values.maxOrNull() ?: 0
        return DexFacts(
            entry = index.entry,
            offChain = offChain,
            definedClasses = index.classes.keys.map(::dotted).toSortedSet(),
            providerSubclasses = providers,
            httpClients = http.toSortedSet(),
            conscryptInstalled = index.callSites.any { it.ownerType == "Lorg/conscrypt/Conscrypt;" && it.methodName == "newProvider" },
            codeBytes = index.codeBytes,
            calledOccurrencesNonLibrary = 0,
            stringStats = StringStats(long.size, long.count { entropy(it) >= entropyBits }),
            decryptorMaxSites = decryptor,
            reflectionSites = index.callSites.count { "${it.ownerType}->${it.methodName}" in REFLECTION },
            methodCount = index.methodCount,
            dexLoaderCalls = index.callSites.count { it.methodName == "<init>" && it.ownerType in DEX_LOADERS },
            debuggableHints = index.staticConstants.any { it.classType.endsWith("/BuildConfig;") && it.name == "DEBUG" && it.value == "true" },
            // The sort is stable and the cap cuts from the end, so a note-only site never pushes another one out.
            loaderSites = listed(loaders).map { it.copy(method = shortened(it.method)) }.distinct(),
            loaderSiteCount = loaders.size,
            loaderNoteCount = loaders.count { !it.lowersLevel },
            openLoaders = found.open,
            outlineCalls = calls,
            outlineCallsCut = callsCut || damagedCallSites,
        )
    }

    /** The sites a file or a helper lists. The cap cuts from the end, so a note-only site never pushes another one out. */
    internal fun listed(sites: Collection<LoaderSite>): List<LoaderSite> =
        sites.sortedWith(compareBy<LoaderSite> { !it.lowersLevel }.thenBy { it.loader }.thenBy { it.method }.thenBy { it.entry })
            .take(MAX_LOADER_SITES)

    private class Loaders(val closed: Set<LoaderSite>, val open: List<OpenLoader>)

    /**
     * The methods that call a loader's constructor, synthetic code followed to the method that owns it ([Attribution]).
     * Names are complete here; only the listed ones are shortened.
     */
    private fun loaderSites(index: DexIndex, libraryPrefixes: List<String>, soleDex: Boolean): Loaders {
        val calls = index.callSites.filter { it.methodName == "<init>" && it.ownerType in LOADERS }
        if (calls.isEmpty()) return Loaders(emptySet(), emptyList())
        val attribution = Attribution.of(index)
        // Only in an R8-merged class does the offset decide the owner; elsewhere one call per method is enough.
        val closed = HashSet<LoaderSite>()
        val open = LinkedHashMap<Pair<CodeLoader, String>, MutableSet<String>>()
        calls.distinctBy { c ->
            val symbol = c.location.symbol
            Triple(c.ownerType, symbol, c.location.offset.takeIf { symbol?.substringBefore("->") in index.mergedLambdas })
        }.forEach { c ->
            val loader = LOADERS.getValue(c.ownerType)
            // An outline can be called from another DEX file too: library callers seen here prove nothing then.
            val helper = c.location.symbol.orEmpty()
            val hiddenCallers = !soleDex && Attribution.isOutline(helper.substringBefore("->"))
            val sites = attribution.locate(c.location).mapNotNull { at ->
                val symbol = at.symbol ?: return@mapNotNull null
                val cls = dotted(symbol.substringBefore("->"))
                val method = cls + "." + symbol.substringAfter("->").substringBefore("(")
                // Still in an outline: the real caller is not in this file and may be the app's code.
                // A merged class left here has no creator in this file: app code in another one may create it.
                val mergedElsewhere = !soleDex && symbol.substringBefore("->") in index.mergedLambdas
                val inLibrary = !hiddenCallers && !mergedElsewhere && !Attribution.isOutline(cls) && libraryPrefixes.any(cls::startsWith)
                LoaderSite(index.entry, loader, method, inLibrary)
            }
            // Over the cap a helper stays as it is: no caller in another file is looked for.
            if (hiddenCallers && (open.size < MAX_LOADER_SITES || (loader to helper) in open)) {
                sites.forEach { open.getOrPut(loader to helper) { sortedSetOf() } += shortened(it.method) }
            } else {
                closed += sites
            }
        }
        return Loaders(closed, open.map { (key, methods) -> OpenLoader(key.first, key.second, methods.toList()) })
    }

    /**
     * Who in this file calls an outline method whose callers count: one that is open here, or one this file does not
     * define. A caller that stays in an outline is unknown. The second value says that the cap cut the list.
     */
    private fun outlineCalls(index: DexIndex, libraryPrefixes: List<String>, open: List<OpenLoader>): Pair<List<OutlineCall>, Boolean> {
        val openHelpers = open.mapTo(HashSet()) { it.helper }
        val attribution = Attribution.of(index)
        val seen = HashSet<Triple<String, String?, Long?>>()
        val out = LinkedHashSet<OutlineCall>()
        for (c in index.callSites) {
            if (!Attribution.isOutline(c.ownerType)) continue
            val target = "${c.ownerType}->${c.methodName}${c.descriptor}"
            if (c.ownerType in index.classes && target !in openHelpers) continue
            val symbol = c.location.symbol
            if (!seen.add(Triple(target, symbol, c.location.offset.takeIf { symbol?.substringBefore("->") in index.mergedLambdas }))) continue
            if (seen.size > MAX_OUTLINE_CALLS || out.size > MAX_OUTLINE_CALLS) return emptyList<OutlineCall>() to true
            if (Attribution.isOutline(symbol.orEmpty().substringBefore("->"))) {
                out += OutlineCall(target, null, false)
                continue
            }
            // Another file can create a merged class with any id: its package name says nothing about the caller.
            val viaMerged = symbol.orEmpty().substringBefore("->") in index.mergedLambdas
            attribution.locate(c.location).forEach { at ->
                val caller = at.symbol.orEmpty()
                val cls = dotted(caller.substringBefore("->"))
                out += if (caller.isEmpty() || Attribution.isOutline(cls)) {
                    OutlineCall(target, null, false)
                } else {
                    val method = cls + "." + caller.substringAfter("->").substringBefore("(")
                    val inLibrary = !viaMerged && caller.substringBefore("->") !in index.mergedLambdas && libraryPrefixes.any(cls::startsWith)
                    OutlineCall(target, shortened(method), inLibrary)
                }
            }
        }
        return out.toList() to false
    }

    private fun shortened(name: String): String {
        if (name.length <= MAX_METHOD_CHARS) return name
        var from = name.length - MAX_METHOD_CHARS + 1
        if (name[from].isLowSurrogate()) from++
        return "\u2026" + name.substring(from)
    }

    /** `Lcom/x/Foo$1;` → `com.x.Foo$1`. */
    public fun dotted(descriptor: String): String =
        if (descriptor.startsWith("L") && descriptor.endsWith(";")) descriptor.substring(1, descriptor.length - 1).replace('/', '.') else descriptor

    /** Shannon entropy in bits per character. */
    public fun entropy(s: String): Double {
        if (s.isEmpty()) return 0.0
        val counts = s.groupingBy { it }.eachCount().values
        return -counts.sumOf { c -> val p = c.toDouble() / s.length; p * ln(p) } / ln(2.0)
    }
}
