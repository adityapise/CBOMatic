package dev.cbomatic.analyzers.native

import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.LibraryFound
import dev.cbomatic.api.Location
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.PqcMarkers
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.Usage

/**
 * PQC markers in native libraries (§5.6, A.16): marker strings and DER OIDs in read-only PT_LOAD data. Every marker is
 * an [AlgorithmUse] with usage **CAPABILITY** and a fixed note ([capabilityNote]); never CALLED, so never counted as
 * HYBRID use.
 * - A marker contained in a longer marker found in the same string counts once (`MLKEM768` inside `X25519MLKEM768`).
 * - A string marker that is an OID prefix (`2.16.840.1.101.3.4.4.`, `2.16.840.1.101.3.4.3.1`) reports the whole dotted
 *   OID, and only when the OID is longer than the prefix (`2.16.840.1.101.3.4.3.1` itself is dsa-with-sha224).
 * - DER OID prefixes report the decoded dotted OID.
 * - Draft markers (`X25519Kyber768Draft00`) give no asset: only a library marker with the fixed draft note.
 * One finding per (library file, value), at its first offset.
 */
public class PqcMarkerScanner(private val data: PqcMarkers?) {
    private val words = data?.strings.orEmpty().filterNot(::isOidPrefix).sortedByDescending { it.length }
    private val oidPrefixes = data?.strings.orEmpty().filter(::isOidPrefix)
    private val drafts = data?.draftStrings.orEmpty()
    private val found = sortedMapOf<String, Long>()
    private val draftFound = sortedMapOf<String, Long>()

    /** The DER needles (hex → bytes) to search the raw read-only bytes for. */
    public val derNeedles: List<ByteArray> = data?.derOidPrefixes.orEmpty().map(::hexBytes)

    /** Feeds one PT_LOAD string. */
    public fun accept(offset: Long, text: String) {
        if (data == null) return
        val hits = words.filter { it in text }
        hits.filter { h -> hits.none { it != h && h in it } }.forEach { found.putIfAbsent(it, offset) }
        for (p in oidPrefixes) {
            var i = text.indexOf(p)
            while (i >= 0) {
                val oid = OID.find(text, i)?.takeIf { it.range.first == i }?.value
                if (oid != null && oid.length > p.length && !text.getOrNull(i - 1).isOidChar()) found.putIfAbsent(oid, offset + i)
                i = text.indexOf(p, i + 1)
            }
        }
        drafts.filter { it in text }.forEach { draftFound.putIfAbsent(it, offset) }
    }

    /** A DER OID found at [offset]: [der] is the full `06 len value` encoding. */
    public fun acceptDer(offset: Long, der: ByteArray) {
        dotted(der)?.let { found.putIfAbsent(it, offset) }
    }

    /** CAPABILITY findings for library [path] shown as [display]. */
    public fun findings(display: String, path: String): List<RawFinding> = found.map { (value, offset) ->
        AlgorithmUse(
            Location(display, null, offset), OwnerHint.NativeFile(path), Usage.CAPABILITY, Confidence.MEDIUM, NativeAnalyzer.ID, SINK, ArgValue.Const(value), null,
            sortedMapOf(NOTE to ArgValue.Const(capabilityNote(value))), emptyList(), null,
        )
    }

    /**
     * Draft markers, as one [LibraryFound] for the library file itself (named by its file name, the attributor's native
     * owner name); empty without a draft marker.
     */
    public fun draftFindings(display: String, path: String): List<LibraryFound> {
        if (draftFound.isEmpty()) return emptyList()
        return listOf(
            LibraryFound(
                Location(display, null, draftFound.values.min()), OwnerHint.NativeFile(path), Usage.CAPABILITY, Confidence.MEDIUM, NativeAnalyzer.ID,
                path.substringAfterLast('/'), null, NativeFingerprinter.NATIVE, ComponentKind.NATIVE_LIB, emptyList(), emptyList(),
                draftFound.keys.map { "$DRAFT_MARKER:$it" },
            ),
        )
    }

    public companion object {
        /** `sinkApi` of a native marker occurrence. */
        public const val SINK: String = "native-string"

        /** Param holding the fixed note. */
        public const val NOTE: String = "note"

        /** Marker prefix of a pre-standard draft hybrid on a library finding. */
        public const val DRAFT_MARKER: String = "pqc-draft"

        /** Fixed text for draft markers (A.16, M0-11). */
        public const val DRAFT_NOTE: String = "pre-standard Kyber draft hybrid; not ML-KEM"

        private val OID = Regex("[0-9]+(?:\\.[0-9]+)+")

        /**
         * TLS key-exchange group names in the IANA "TLS Supported Groups" registry (hybrid and pure ML-KEM groups). Only
         * these get the TLS wording of §5.6; every other marker (ML-KEM-768, ML-DSA, OIDs) gets the general §5.3 wording.
         */
        public val TLS_GROUPS: Set<String> =
            sortedSetOf("MLKEM512", "MLKEM768", "MLKEM1024", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519MLKEM768")

        /** The fixed text: §5.6 for TLS group names, §5.3 ("use not determinable statically") for the rest. */
        public fun capabilityNote(value: String): String =
            if (value in TLS_GROUPS) "library supports $value; use in TLS not determinable statically" else "library supports $value; use not determinable statically"

        private fun isOidPrefix(s: String): Boolean = s.isNotEmpty() && s.all { it.isDigit() || it == '.' } && '.' in s

        private fun Char?.isOidChar(): Boolean = this != null && (isDigit() || this == '.')

        private fun hexBytes(hex: String): ByteArray = ByteArray(hex.length / 2) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

        /** Dotted form of a DER OID (`06 len value`); null when malformed. */
        internal fun dotted(der: ByteArray): String? {
            if (der.size < 3 || der[0].toInt() != 0x06 || der[1].toInt() != der.size - 2) return null
            val parts = mutableListOf<Long>()
            var v = 0L
            for (i in 2 until der.size) {
                val b = der[i].toInt() and 0xff
                v = (v shl 7) or (b and 0x7f).toLong()
                if (b and 0x80 == 0) {
                    parts += v
                    v = 0
                }
            }
            if (parts.isEmpty() || (der.last().toInt() and 0x80) != 0) return null
            val first = parts[0]
            val head = if (first < 40) listOf(0L, first) else if (first < 80) listOf(1L, first - 40) else listOf(2L, first - 80)
            return (head + parts.drop(1)).joinToString(".")
        }
    }
}
