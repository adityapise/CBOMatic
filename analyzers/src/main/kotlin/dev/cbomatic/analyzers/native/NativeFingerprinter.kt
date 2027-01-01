package dev.cbomatic.analyzers.native

import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.LibraryFound
import dev.cbomatic.api.Location
import dev.cbomatic.api.NativeFingerprint
import dev.cbomatic.api.NativeFingerprints
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.Usage

/**
 * Version fingerprints of A.16 (cut item 5; §5.6): regexes on read-only PT_LOAD strings, or on the file name (Cronet).
 * One [LibraryFound] per (library file, fingerprint), named by the knowledge id (`openssl`), version from the regex group
 * on the first match in file order. OpenSSL 1.0.x / 1.1.1 is the raw signal for the `LIB-EOL-OPENSSL` component note,
 * which the policy engine evaluates on library + version. BoringSSL is never versioned ("unknown version").
 * Cut item 5 removes this class only; the reader and the PQC markers stay.
 */
public class NativeFingerprinter(data: NativeFingerprints) {
    private val enabled = data.fingerprints.filter { it.enabled }.sortedBy { it.name }
    private val onStrings = enabled.filter { it.on == NativeFingerprint.ON_STRING }.map { it to Regex(it.regex) }
    private val onFileName = enabled.filter { it.on == NativeFingerprint.ON_FILE_NAME }.map { it to Regex(it.regex) }
    private val hits = sortedMapOf<String, Hit>()

    private data class Hit(val offset: Long?, val version: String?)

    /** Feeds one PT_LOAD string; the first match of each fingerprint wins. */
    public fun accept(offset: Long, text: String) {
        for ((f, r) in onStrings) {
            if (f.name in hits) continue
            val m = r.find(text) ?: continue
            hits[f.name] = Hit(offset, f.version?.let { m.groupValues.getOrNull(it) }?.takeIf { it.isNotEmpty() })
        }
    }

    /** The findings for library [path] (entry path, the attributor's native hint) shown as [display]. */
    public fun findings(display: String, path: String): List<LibraryFound> {
        val file = path.substringAfterLast('/')
        for ((f, r) in onFileName) {
            if (f.name in hits) continue
            val m = r.find(file) ?: continue
            hits[f.name] = Hit(null, f.version?.let { m.groupValues.getOrNull(it) }?.takeIf { it.isNotEmpty() })
        }
        return hits.map { (name, h) ->
            LibraryFound(
                Location(display, null, h.offset), OwnerHint.NativeFile(path), Usage.CAPABILITY, Confidence.MEDIUM, NativeAnalyzer.ID, name, h.version,
                NATIVE, ComponentKind.NATIVE_LIB, emptyList(), emptyList(), listOf("$MARKER:$name"),
            )
        }
    }

    public companion object {
        public const val NATIVE: String = "native"

        /** Marker prefix of a version-fingerprint detection. */
        public const val MARKER: String = "fingerprint"
    }
}
