package dev.cbomatic.analyzers.material

import dev.cbomatic.analyzers.hermes.HbcException
import dev.cbomatic.analyzers.hermes.HbcFile
import dev.cbomatic.analyzers.hermes.HbcString
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.JsMarker
import dev.cbomatic.api.LibraryFound
import dev.cbomatic.api.Location
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.Usage
import java.util.Locale

/**
 * JS and Hermes bundles (§5.5 JS row, emergency cut E-2): `index.android.bundle`, `assets/www/**/*.js` and
 * `public/**/*.js` (also under `assets/`) as text, any file with the HBC magic as bytes. JS call sites are not analysed;
 * of Hermes bytecode only the string table is used here, to name libraries.
 */
public object JsMaterial {
    private const val BUNDLE = "index.android.bundle"
    private val JS_FOLDERS = listOf("assets/www/", "assets/public/", "public/")

    /** HBC magic `C6 1F BC 03 C1 03 19 1F` and its delta form `39 E0 43 FC 3E FC E6 E0`, file order (A.16, M0-11). */
    private val HBC_MAGIC = hex("C61FBC03C103191F")
    private val HBC_DELTA_MAGIC = hex("39E043FC3EFCE6E0")

    /** Pins and markers are kept as findings of the material analyzer; [SOURCE_JS] / [SOURCE_HBC] name the source. */
    public const val SOURCE_JS: String = "js"
    public const val SOURCE_HBC: String = "hermes"

    /** A UTF-16LE run (Hermes stores strings with any non-ASCII character that way) must be this long to be read. */
    private const val MIN_UTF16_CHARS = MaterialScanner.MIN_ENCODED_CHARS
    private const val FIRST_PRINTABLE = 0x20
    private const val LAST_PRINTABLE = 0x7e

    public fun isJsPath(path: String): Boolean {
        val lower = path.lowercase(Locale.ROOT)
        return path.substringAfterLast('/') == BUNDLE || (lower.endsWith(".js") && JS_FOLDERS.any { path.startsWith(it) })
    }

    /** JavaScript outside the folders of [isJsPath] (C19). */
    public fun isOtherJs(path: String): Boolean = path.endsWith(".js", ignoreCase = true) && !isJsPath(path)

    /** Any bytecode version: only the 8 magic bytes are checked (M0-11). */
    public fun isHbc(b: ByteArray): Boolean = startsWith(b, HBC_MAGIC) || startsWith(b, HBC_DELTA_MAGIC)

    /** A JS text bundle: PEM, armour-less base64 SPKI/PKCS#8 and pins on the joined and unescaped text. */
    public fun scanJs(b: ByteArray, scanner: MaterialScanner, shown: String, analyzer: String): Scanned {
        val text = JsText.prepare(String(b, Charsets.UTF_8))
        scanner.scanText(text, Origin(null, null, Confidence.MEDIUM, null), MaterialScanner.JS_SHAPES)
        val pins = PinStrings.findings(PinStrings.find(text).map { it to null }, shown, SOURCE_JS, analyzer, null)
        return Scanned(text, pins)
    }

    /**
     * A Hermes bundle scanned as bytes: the 8-bit view (ASCII string storage, where PEM and base64 live) and every
     * UTF-16LE run of printable characters. Pins carry their byte offset.
     */
    public fun scanHbc(b: ByteArray, scanner: MaterialScanner, shown: String, analyzer: String): Scanned {
        val text = String(b, Charsets.ISO_8859_1)
        val at = Origin(null, null, Confidence.MEDIUM, null)
        scanner.scanText(text, at, MaterialScanner.JS_SHAPES)
        val pins = PinStrings.find(text).map { it to it.offset.toLong() }.toMutableList()
        for ((offset, run) in utf16Runs(b)) {
            scanner.scanText(run, at.copy(offset = offset), MaterialScanner.JS_SHAPES)
            PinStrings.find(run).forEach { pins += it to offset + 2L * it.offset }
        }
        return Scanned(text, PinStrings.findings(pins, shown, SOURCE_HBC, analyzer, null), glued = true, table = stringTable(b))
    }

    /** The string table, or null for a version we do not read, the delta form and a broken or cut-off file. */
    private fun stringTable(b: ByteArray): List<HbcString>? = try {
        HbcFile.read(b).strings
    } catch (_: HbcException) {
        null
    }

    /**
     * What a bundle scan leaves for the marker step: the text it searched, its pin findings and, for a Hermes file
     * that can be read, its string [table] (valid only while the file's bytes are).
     */
    public class Scanned(
        public val text: String,
        public val pins: List<RawFinding>,
        public val glued: Boolean = false,
        public val table: List<HbcString>? = null,
    )

    /** (byte offset, text) of every UTF-16LE run of at least [MIN_UTF16_CHARS] printable ASCII characters. */
    internal fun utf16Runs(b: ByteArray): List<Pair<Long, String>> {
        val out = mutableListOf<Pair<Long, String>>()
        val sb = StringBuilder()
        var start = 0
        var p = 0
        while (p + 1 < b.size) {
            val lo = b[p].toInt() and 0xff
            if (b[p + 1].toInt() == 0 && lo in FIRST_PRINTABLE..LAST_PRINTABLE) {
                if (sb.isEmpty()) start = p
                sb.append(lo.toChar())
                p += 2
            } else {
                if (sb.length >= MIN_UTF16_CHARS) out += start.toLong() to sb.toString()
                sb.setLength(0)
                p++
            }
        }
        if (sb.length >= MIN_UTF16_CHARS) out += start.toLong() to sb.toString()
        return out
    }

    // --- (cut item 8) JS library markers --------------------------------------------------------------------------

    /**
     * JS library markers (A.16 `js-markers.yaml`): one CAPABILITY [LibraryFound] per library (LOW, kind LIBRARY,
     * ecosystem `js`), with its notes (crypto-js: `JS-CRYPTOJS-PASSPHRASE`) and the markers seen, sorted.
     *
     * With a string [JsMaterial.Scanned.table] only whole entries count: every string of one of the library's groups,
     * or, for a library without a group, one of its markers. Without one, a marker counts when it occurs in the text
     * with no letter or digit on either side. [JsMaterial.Scanned.glued] (an unreadable Hermes file, owner decision
     * 19 Dec 2026): Hermes stores its strings end to end, so a marker can touch the next string. There a marker of at
     * least [MIN_GLUED_MARKER] characters counts with any neighbours (still case-sensitive, exact); shorter markers
     * (`KJUR`, `RNRSA`, `EvpKDF`) keep the token rule.
     */
    public fun markers(scanned: Scanned, markers: List<JsMarker>, shown: String, analyzer: String): List<LibraryFound> {
        val whole = scanned.table?.let { wholeStrings(it, markers) }
        return markers.mapNotNull { m ->
            val seen = when {
                whole == null -> m.markers.filter { containsToken(scanned.text, it) || (scanned.glued && containsGlued(scanned.text, it)) }
                m.strings.isEmpty() -> m.markers.filter { it in whole }
                else -> m.strings.filter { whole.containsAll(it) }.flatten().distinct()
            }.sorted()
            if (seen.isEmpty()) {
                null
            } else {
                LibraryFound(
                    Location(shown, null, null), OwnerHint.ScriptBundle(shown), Usage.CAPABILITY, Confidence.LOW, analyzer, m.library, null, ECOSYSTEM_JS,
                    ComponentKind.LIBRARY, emptyList(), m.notes.sorted(), seen,
                )
            }
        }.sortedBy { it.name }
    }

    /**
     * The strings [markers] ask for that are entries of [table]. Only entries of a wanted length are decoded: many
     * entries may point at one large range.
     */
    private fun wholeStrings(table: List<HbcString>, markers: List<JsMarker>): Set<String> {
        val wanted = markers.flatMapTo(HashSet()) { m -> if (m.strings.isEmpty()) m.markers else m.strings.flatten() }
        val lengths = wanted.mapTo(HashSet()) { it.length }
        val seen = HashSet<String>()
        for (s in table) {
            if (s.length !in lengths) continue
            val text = s.text()
            if (text in wanted) seen += text
        }
        return seen
    }

    public const val ECOSYSTEM_JS: String = "js"

    /** Shortest marker that may count without a token boundary in a Hermes bundle. */
    internal const val MIN_GLUED_MARKER: Int = 8

    /** True if [token] is long enough to count glued to other text, and occurs in [text]. */
    internal fun containsGlued(text: String, token: String): Boolean = token.length >= MIN_GLUED_MARKER && text.contains(token)

    /** True if [token] occurs in [text] with no letter or digit right before or after it. */
    internal fun containsToken(text: String, token: String): Boolean {
        var from = 0
        while (true) {
            val i = text.indexOf(token, from)
            if (i < 0) return false
            val before = if (i > 0) text[i - 1] else ' '
            val after = if (i + token.length < text.length) text[i + token.length] else ' '
            if (!before.isLetterOrDigit() && !after.isLetterOrDigit()) return true
            from = i + 1
        }
    }

    private fun startsWith(b: ByteArray, magic: ByteArray): Boolean = b.size >= magic.size && magic.indices.all { b[it] == magic[it] }

    private fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
}
