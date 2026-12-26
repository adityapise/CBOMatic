package dev.cbomatic.analyzers.coverage

import dev.cbomatic.analyzers.dex.DexFactsBuilder
import dev.cbomatic.analyzers.dex.DexIndex
import dev.cbomatic.analyzers.dex.InvokeKind
import dev.cbomatic.api.ObfuscationEvidence

/**
 * Counts behind the A.15 obfuscation indicators for one DEX file, non-library code only (cut item 13). [decryptorSites]
 * counts static call sites per decryptor-shaped method (`Lx;->m(I)Ljava/lang/String;`), from any caller in this file;
 * files are merged before the threshold so a decryptor called from several DEX files is seen whole.
 */
public data class ObfuscationFacts(
    val stringsCounted: Int,
    val stringsHighEntropy: Int,
    val constStringMethods: Int,
    val reflectionSites: Int,
    val methods: Int,
    val decryptorSites: Map<String, Int>,
)

/** Cut item 13: computes and merges [ObfuscationFacts]; the thresholds are applied by the engine (A.15). */
public object Obfuscation {
    private const val STRING = "Ljava/lang/String;"

    /**
     * A.15 decryptor shapes: `(String)String`, `([B)String`, `(I)String`, `(II)String`, plus the two-argument
     * data-and-key forms of StringFog, `(String,String)String` and `([B,[B)String` (FIX04; zoo-strenc-r8, T05b open point).
     */
    private val DECRYPTOR_DESCRIPTORS = setOf(
        "($STRING)$STRING", "([B)$STRING", "(I)$STRING", "(II)$STRING", "($STRING$STRING)$STRING", "([B[B)$STRING",
    )

    /** A.15 reflection calls: `Class.forName`, `Method.invoke`, `Class.getDeclaredMethod`. */
    private val REFLECTION = setOf("Ljava/lang/Class;->forName", "Ljava/lang/reflect/Method;->invoke", "Ljava/lang/Class;->getDeclaredMethod")

    /**
     * [isLibrary] takes a dotted class name. Strings count once per file when a non-library class uses them, are at
     * least [minLength] characters and contain no space; high-entropy at or above [entropyBits] bits per character.
     */
    public fun of(index: DexIndex, isLibrary: (String) -> Boolean, minLength: Int, entropyBits: Double): ObfuscationFacts {
        val own = index.classStats.filterKeys { !isLibrary(DexFactsBuilder.dotted(it)) }
        val strings = own.values.flatMap { it.noSpaceStrings }.filter { it.length >= minLength }.toSortedSet()
        val callerOwn = { symbol: String? -> symbol != null && !isLibrary(DexFactsBuilder.dotted(symbol.substringBefore("->"))) }
        val decryptors = index.callSites
            .filter { it.kind == InvokeKind.STATIC && it.descriptor in DECRYPTOR_DESCRIPTORS && !isLibrary(DexFactsBuilder.dotted(it.ownerType)) }
            .groupingBy { "${it.ownerType}->${it.methodName}${it.descriptor}" }.eachCount().toSortedMap()
        return ObfuscationFacts(
            stringsCounted = strings.size,
            stringsHighEntropy = strings.count { DexFactsBuilder.entropy(it) >= entropyBits },
            constStringMethods = own.values.sumOf { it.constStringMethods },
            reflectionSites = index.callSites.count { "${it.ownerType}->${it.methodName}" in REFLECTION && callerOwn(it.location.symbol) },
            methods = own.values.sumOf { it.methods },
            decryptorSites = decryptors,
        )
    }

    /** Sums the files of the ART chain; the decryptor count is the most-called method after merging call sites. */
    public fun merge(files: List<ObfuscationFacts>): ObfuscationEvidence {
        val sites = sortedMapOf<String, Int>()
        files.forEach { f -> f.decryptorSites.forEach { (m, n) -> sites.merge(m, n, Int::plus) } }
        return ObfuscationEvidence(
            stringsCounted = files.sumOf { it.stringsCounted },
            stringsHighEntropy = files.sumOf { it.stringsHighEntropy },
            decryptorMaxSites = sites.values.maxOrNull() ?: 0,
            constStringMethods = files.sumOf { it.constStringMethods },
            reflectionSites = files.sumOf { it.reflectionSites },
            methods = files.sumOf { it.methods },
        )
    }
}
