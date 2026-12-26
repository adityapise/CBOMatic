package dev.cbomatic.analyzers.tls

import dev.cbomatic.analyzers.dex.DexFacts
import dev.cbomatic.analyzers.native.NativeLibFact
import dev.cbomatic.api.EntryRef
import java.util.Locale

/**
 * A TLS stack bundled as a native library: `bundled:<name>@<version|unknown>`, one per library copy (ABI); [entry] is
 * the display path, [path] the container-relative path (the attributor's native hint, as in P10).
 */
public data class BundledStack(val stack: String, val entry: String, val path: String)

/**
 * The TLS stacks of one app (§5.3 table), from every DEX file's [DexFacts] and every [NativeLibFact]:
 * - [platformClients]: platform-stack HTTP clients in DEX (`okhttp3`, `HttpsURLConnection`, `cronet`). NSC pins count as
 *   "pinned" only when this is not empty.
 * - [javaStack]: the stack `javax.net.ssl` calls in DEX run on: `bundled:conscrypt@<ver>` when Conscrypt is installed
 *   as a provider (`Conscrypt.newProvider()` call) or OkHttp's Conscrypt platform class is present together with
 *   Conscrypt itself; else `platform`.
 * - [bundled]: TLS libraries found by native fingerprints, except the Conscrypt and Flutter engine libraries (their own
 *   stacks). Per file the most specific fingerprint wins: Cronet, then BoringSSL (it carries an "OpenSSL 1.1.1"
 *   compatibility string), then OpenSSL, wolfSSL, mbedTLS.
 * - [dart]: the Flutter engine `libflutter.so` (stack `dart`; the NSC does not apply).
 * - [dotnet]: .NET for Android assemblies present (NSC scope note only; no stack of its own in v0.1).
 */
public class TlsStacks(
    public val platformClients: Set<String>,
    public val javaStack: String,
    public val bundled: List<BundledStack>,
    public val dart: String?,
    public val dotnet: Boolean,
) {
    public companion object {
        public const val PLATFORM: String = "platform"
        public const val DART: String = "dart"
        public const val UNKNOWN_VERSION: String = "unknown"
        private const val OKHTTP_CONSCRYPT = "okhttp3.internal.platform.ConscryptPlatform"
        private const val CONSCRYPT_PACKAGE = "org.conscrypt."
        private val TLS_LIBS = listOf("cronet", "boringssl", "openssl", "wolfssl", "mbedtls")
        private val DOTNET = listOf(
            Regex("^assemblies/assemblies[^/]*\\.blob$"), Regex("^assemblies/[^/]+\\.dll$"), Regex("^lib/[^/]+/libassemblies\\.[^/]+\\.blob\\.so$"),
            Regex("^lib/[^/]+/libassembly-store\\.so$"), Regex("^lib/[^/]+/lib_[^/]+\\.dll\\.so$"), Regex("^lib/[^/]+/libmonodroid\\.so$"),
        )

        /**
         * [ownNativeLibs]: file-name globs of libraries that are a stack of their own (knowledge `conscrypt` and
         * `flutter` `nativeLibs`); [conscryptVersion] from Maven metadata, if any; [conscryptNativeLibs]: the knowledge
         * `conscrypt` `nativeLibs` globs.
         *
         * The bundled Conscrypt stack needs Conscrypt itself in the app (a class of `org.conscrypt.` defined in DEX, or its
         * JNI library): OkHttp ships a `Conscrypt.newProvider()` call and its `ConscryptPlatform` class in every copy and
         * uses them only when Conscrypt is on the class path (FIX04, calibration point 5: Briar, Element, demo bank).
         */
        public fun resolve(
            dex: List<DexFacts>, native: List<NativeLibFact>, entries: List<EntryRef>, ownNativeLibs: List<String>, conscryptVersion: String?,
            conscryptNativeLibs: List<String> = emptyList(),
        ): TlsStacks {
            val classes = dex.flatMap { it.definedClasses }.toSet()
            val conscryptJni = conscryptNativeLibs.map(::glob)
            val present = classes.any { it.startsWith(CONSCRYPT_PACKAGE) } || native.any { n -> conscryptJni.any { it.matches(n.fileName) } }
            val conscrypt = present && (dex.any { it.conscryptInstalled } || OKHTTP_CONSCRYPT in classes)
            val java = if (conscrypt) "bundled:conscrypt@${conscryptVersion ?: UNKNOWN_VERSION}" else PLATFORM
            val own = ownNativeLibs.map(::glob)
            val byDisplay = entries.associateBy { it.display }
            val bundled = native.filter { n -> own.none { it.matches(n.fileName) } }.mapNotNull { n ->
                val hit = TLS_LIBS.firstNotNullOfOrNull { lib -> n.fingerprints.firstOrNull { it.name == lib } } ?: return@mapNotNull null
                BundledStack("bundled:${hit.name}@${hit.version ?: UNKNOWN_VERSION}", n.entry, byDisplay[n.entry]?.path ?: n.entry)
            }.sortedWith(compareBy({ it.stack }, { it.entry }))
            val flutter = native.filter { it.framework == "flutter-engine" }.minByOrNull { it.entry }?.entry
            val dotnet = entries.any { e -> DOTNET.any { it.matches(e.path) } }
            return TlsStacks(dex.flatMap { it.httpClients }.toSortedSet(), java, bundled, flutter, dotnet)
        }

        /** `libcronet.*.so` → regex; only `*` and `?` are special. */
        public fun glob(g: String): Regex = Regex(
            g.lowercase(Locale.ROOT).map { c ->
                when (c) {
                    '*' -> "[^/]*"
                    '?' -> "[^/]"
                    else -> Regex.escape(c.toString())
                }
            }.joinToString(""),
            RegexOption.IGNORE_CASE,
        )
    }
}
