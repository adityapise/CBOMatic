package dev.cbomatic.analyzers.dex

import dev.cbomatic.analyzers.coverage.ObfuscationFacts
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
    val dynamicLoaderCalls: Int,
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
)

public object DexFactsBuilder {
    private const val PROVIDER = "Ljava/security/Provider;"
    private const val STRING = "Ljava/lang/String;"
    private val LOADERS = setOf(
        "Ldalvik/system/DexClassLoader;", "Ldalvik/system/PathClassLoader;", "Ldalvik/system/InMemoryDexClassLoader;",
        "Ldalvik/system/BaseDexClassLoader;",
    )

    /** The two loaders A.15 names for `ENCRYPTED-CODE-SUSPECTED` and `PROTECTOR-GENERIC`. */
    private val DEX_LOADERS = setOf("Ldalvik/system/DexClassLoader;", "Ldalvik/system/InMemoryDexClassLoader;")
    private val REFLECTION = setOf(
        "Ljava/lang/Class;->forName", "Ljava/lang/Class;->getDeclaredMethod", "Ljava/lang/Class;->getMethod",
        "Ljava/lang/reflect/Method;->invoke",
    )

    public fun build(index: DexIndex, offChain: Boolean, entropyBits: Double, minLength: Int): DexFacts {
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
            dynamicLoaderCalls = index.callSites.count { it.methodName == "<init>" && it.ownerType in LOADERS },
            dexLoaderCalls = index.callSites.count { it.methodName == "<init>" && it.ownerType in DEX_LOADERS },
            debuggableHints = index.staticConstants.any { it.classType.endsWith("/BuildConfig;") && it.name == "DEBUG" && it.value == "true" },
        )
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
