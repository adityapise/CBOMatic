package dev.cbomatic.api

import dev.cbomatic.api.ModelOrder.requireSortedDistinct
import kotlinx.serialization.Serializable

/** The one part of React Native code that is analysed (H08b); every text that names it takes it from here. */
public const val REACT_NATIVE_KNOWN_CALLS: String = "calls into known builds of crypto-js, node-forge and jsencrypt"

/**
 * Cross-platform frameworks of §5.7; [code] is the A.15 signal suffix (`FRAMEWORK-<code>`). What the texts say about each
 * is here: [notAnalysed] names its code, [exception] what of it is analysed after all, [stdout] is the short form of the
 * result line, [limit] the sentence of the cross-platform text and [seen] what that text adds to the CBOM's sources.
 */
public enum class Framework(
    public val code: String,
    public val display: String,
    public val notAnalysed: String,
    public val exception: String = "",
    public val stdout: String = notAnalysed,
    public val limit: String = "$notAnalysed is not analysed by CBOMatic.",
    public val seen: String = "",
) {
    FLUTTER("FLUTTER", "Flutter", "Dart code"),
    RN(
        "RN", "React Native", "JavaScript and Hermes code", ", except $REACT_NATIVE_KNOWN_CALLS in Hermes bytecode", "most JavaScript code",
        "of the JavaScript code, only $REACT_NATIVE_KNOWN_CALLS in Hermes bytecode are analysed. All other JavaScript is not analysed.",
        "these calls, ",
    ),
    DOTNET("DOTNET", ".NET", ".NET assemblies"),
    UNITY("UNITY", "Unity", "IL2CPP code"),
    CORDOVA("CORDOVA", "Cordova/Capacitor", "JavaScript code"),
    ;

    /** `FRAMEWORK-FLUTTER`. */
    public val signal: String get() = "FRAMEWORK-$code"
}

/**
 * One code-bearing entry and its size; [framework] is null for DEX, suspected encrypted assets and JS of no known framework.
 * [analysedBytes] is the part an analyzer read as code. It counts in [CoverageEvidence.codeNotAnalysed] and
 * [CoverageEvidence.runtimeCode]; an entry of [CoverageEvidence.codeAnalysed] is analysed as a whole.
 */
@Serializable
public data class CodeEntry(val entry: String, val bytes: Long, val framework: Framework? = null, val analysedBytes: Long = 0) {
    init {
        require(analysedBytes in 0..bytes) { "analysedBytes $analysedBytes is not between 0 and $bytes" }
    }
}

/** Non-library DEX counts behind the A.15 obfuscation indicators (cut item 13), summed over the ART-chain DEX files. */
@Serializable
public data class ObfuscationEvidence(
    /** `const-string` values of at least `obfStringMinLength` characters with no space. */
    val stringsCounted: Int,
    /** Of those, the ones at or above `obfStringEntropyBits`. */
    val stringsHighEntropy: Int,
    /**
     * Call sites of the most-called decryptor-shaped static method (`(String)String`, `([B)String`, `(I)String`,
     * `(II)String`, `(String,String)String`, `([B,[B)String`).
     */
    val decryptorMaxSites: Int,
    /** Non-library methods that contain a `const-string`. */
    val constStringMethods: Int,
    /** `Class.forName` + `Method.invoke` + `getDeclaredMethod` call sites. */
    val reflectionSites: Int,
    /** Non-library methods. */
    val methods: Int,
)

/** The class loaders of `dalvik.system` whose construction is reported; [name] is the class name. */
public enum class CodeLoader(
    /** True for the two loaders A.15 also feeds to the protector and encrypted-code rules: they count even inside a library. */
    public val loadsCodeFiles: Boolean,
) {
    DexClassLoader(true),
    InMemoryDexClassLoader(true),
    PathClassLoader(false),
    DelegateLastClassLoader(false),
    BaseDexClassLoader(false),
}

/** One method that constructs a class loader, a subclass constructor calling `super` included. */
@Serializable
public data class LoaderSite(
    /** The DEX file, or the jar of a library. */
    val entry: String,
    val loader: CodeLoader,
    /** `com.x.Foo.load`; a very long name keeps its end. */
    val method: String,
    /** The method is in a known library package. */
    val inLibrary: Boolean = false,
) : Comparable<LoaderSite> {
    /** A `PathClassLoader`, `DelegateLastClassLoader` or `BaseDexClassLoader` of a known library is only noted. */
    public val lowersLevel: Boolean get() = loader.loadsCodeFiles || !inLibrary

    override fun compareTo(other: LoaderSite): Int =
        compareValuesBy(this, other, { it.entry }, { it.loader }, { it.method }, { it.inLibrary })
}

/**
 * What the coverage analyzer measured (§5.7, A.15). The engine's pure level function turns it, with every other
 * coverage signal, diagnostics and run flags, into the coverage level. Entry lists are sorted by entry and distinct;
 * per-ABI copies of one code entry are already reduced to the largest copy.
 */
@Serializable
public data class CoverageEvidence(
    /** The main code of the input that was analysed; for Android the ART-chain DEX files whose unit published facts. */
    val codeAnalysed: List<CodeEntry>,
    /** Main code that was not analysed; for Android the ART-chain DEX files whose unit failed or hit a limit. */
    val codeNotAnalysed: List<CodeEntry>,
    /** JS, Hermes, Dart, .NET and IL2CPP code entries (strings only, apart from their [CodeEntry.analysedBytes]), and DEX code that no reader takes. */
    val runtimeCode: List<CodeEntry>,
    /** Frameworks detected by marker files, runtime classes or code entries. */
    val frameworks: List<Framework>,
    /** `HIGH-ENTROPY-ASSET` entries; code only together with a protector or dynamic-loading signal. */
    val highEntropyAssets: List<CodeEntry>,
    /** False when the base manifest says `android:hasCode="false"`. */
    val hasCode: Boolean,
    /** Enabled manifest components and the `Application` class that need code. */
    val manifestCodeClasses: Int,
    /** Of those, the classes no ART-chain DEX file defines; empty when the check could not run. */
    val manifestClassesMissing: List<String>,
    /** The manifest entries the missing classes are declared in. */
    val manifestEntries: List<String>,
    /** Named protectors (A.16 `protectors.yaml`) that matched; names only. */
    val protectorNames: List<String>,
    /** CALLED occurrences in non-library ART-chain DEX code. */
    val calledNonLibrary: Int,
    /** DEX files with `DexClassLoader` / `InMemoryDexClassLoader` constructor calls. */
    val dexLoaderEntries: List<String>,
    /** Null when the obfuscation indicators are not computed (cut item 13). */
    val obfuscation: ObfuscationEvidence?,
    /** Of [manifestClassesMissing], the `Application` class, launcher activities and launcher-alias targets (A.15, changed 26 Dec 2026). */
    val manifestEntryPointsMissing: List<String> = emptyList(),
    /** What the main code is called in signal texts: `DEX` for an app, `class` for a library. */
    val codeWord: String = "DEX",
    /** True when the input is worthless without code (a library): zero code bytes are then MINIMAL. */
    val codeRequired: Boolean = false,
    /** Where class loaders are constructed; at most 1,000 per DEX file, those that lower the level kept first. */
    val loaderSites: List<LoaderSite> = emptyList(),
    /** Sites that lower the level and did not fit into [loaderSites]. */
    val loaderSitesNotListed: Int = 0,
    /** Note-only sites that did not fit into [loaderSites]. */
    val loaderNotesNotListed: Int = 0,
) {
    init {
        requireSortedDistinct(codeAnalysed.map { it.entry }, "codeAnalysed")
        requireSortedDistinct(codeNotAnalysed.map { it.entry }, "codeNotAnalysed")
        requireSortedDistinct(runtimeCode.map { it.entry }, "runtimeCode")
        requireSortedDistinct(frameworks, "frameworks")
        requireSortedDistinct(highEntropyAssets.map { it.entry }, "highEntropyAssets")
        requireSortedDistinct(manifestClassesMissing, "manifestClassesMissing")
        requireSortedDistinct(manifestEntries, "manifestEntries")
        requireSortedDistinct(protectorNames, "protectorNames")
        requireSortedDistinct(dexLoaderEntries, "dexLoaderEntries")
        requireSortedDistinct(loaderSites, "loaderSites")
        requireSortedDistinct(manifestEntryPointsMissing, "manifestEntryPointsMissing")
    }
}
