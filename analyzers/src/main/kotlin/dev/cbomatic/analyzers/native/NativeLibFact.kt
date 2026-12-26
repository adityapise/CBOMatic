package dev.cbomatic.analyzers.native

/** A version-fingerprint hit of one library (knowledge id `openssl`, version or null); read by the TLS stack code (P11a). */
public data class FingerprintHit(val name: String, val version: String?)

/**
 * One per `.so` entry, for the coverage level (P15, §5.7): framework libraries (`libflutter.so`, `libapp.so`,
 * `libil2cpp.so`) and code sizes. [abi] comes from `lib/<abi>/`, else from `e_machine`; null when neither tells.
 */
public data class NativeLibFact(
    /** Entry display path (`base/lib/arm64-v8a/libapp.so`). */
    val entry: String,
    val fileName: String,
    val abi: String?,
    val size: Long,
    /** `flutter-engine`, `flutter-dart`, `unity` or null (see [FRAMEWORK_LIBS]). */
    val framework: String?,
    /** False when the ELF header or program headers could not be read. */
    val elfValid: Boolean,
    val readOnlyLoadBytes: Long,
    /** Fingerprint hits sorted by name; empty when the ELF was not read or cut item 5 is applied. */
    val fingerprints: List<FingerprintHit> = emptyList(),
) {
    public companion object {
        /** File names that mark a cross-platform framework (§5.7). */
        public val FRAMEWORK_LIBS: Map<String, String> = sortedMapOf(
            "libapp.so" to "flutter-dart",
            "libflutter.so" to "flutter-engine",
            "libil2cpp.so" to "unity",
        )

        /**
         * Framework libraries counted once across ABIs and config splits (A.15): per file name the largest copy, ties by
         * entry path. Sorted by file name.
         */
        public fun frameworkLibs(facts: List<NativeLibFact>): List<NativeLibFact> =
            facts.filter { it.framework != null }.groupBy { it.fileName }.toSortedMap().values
                .map { same -> same.sortedWith(compareByDescending<NativeLibFact> { it.size }.thenBy { it.entry }).first() }
    }
}
