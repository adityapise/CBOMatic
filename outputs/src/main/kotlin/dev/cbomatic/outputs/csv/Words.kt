package dev.cbomatic.outputs.csv

import dev.cbomatic.api.CodeMeanings
import dev.cbomatic.api.CoverageNotes
import dev.cbomatic.api.Inventory

/**
 * The one place that says whether the scanned file is an "app" or a "library" (A03b). The app texts are those of v0.1,
 * byte for byte.
 */
public data class Words(val library: Boolean) {
    /** `app` or `library`. */
    public val noun: String get() = if (library) "library" else "app"

    /** A text of the code tables, which are written for an app. */
    public fun worded(text: String, keep: List<String> = emptyList()): String = if (library) CodeMeanings.forLibrary(text, keep) else text

    /** What a value is not visible in. */
    public val binary: String get() = if (library) "library file" else "app binary"

    public companion object {
        public val APP: Words = Words(false)

        public fun of(inv: Inventory): Words = Words(inv.subject.kind.isLibrary)

        /** A platform default with no value, for a library. */
        public const val PLATFORM_DEPENDS: String = CoverageNotes.LIBRARY_PLATFORM_DEFAULT
    }
}
