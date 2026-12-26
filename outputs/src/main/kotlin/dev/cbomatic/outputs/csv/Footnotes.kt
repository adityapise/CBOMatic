package dev.cbomatic.outputs.csv

/** Output footnote codes `[F1]`…`[F7]` (DESIGN §8.4). Not to be confused with the Android checks "M0 Fn". */
public enum class Footnote(public val text: String) {
    F1("n/a: CERT-In defines no value for this asset type"),
    F2("Not visible in the app binary: the value is computed at runtime"),
    F3(
        "Not visible in the app binary: declare it in your supplement file " +
            "(start from examples/supplement.example.yaml; see docs/supplement.md)",
    ),
    F4("Platform default: set by the device's Android version, not by the app"),
    F5("Per device instance: the key is generated on each device at runtime"),
    F6("The APK signing certificate sits in the APK Signing Block and has no file extension"),
    F7("Only a hash of the pinned key is in the app; the key itself is on the server or CA"),
    ;

    /** `[F2]`. */
    public val tag: String get() = "[$name]"

    /** The footnote row cell: `# F2: Not visible in the app binary: …` (A.7). */
    public val row: String get() = "# $name: $text"
}

/** CSV/HTML fallback texts for values that cannot be observed (§8.3), each ending in its footnote code. */
public object Fallback {
    public val NA: String = "n/a ${Footnote.F1.tag}"
    public val RUNTIME: String = "not visible in the app binary ${Footnote.F2.tag}"
    public val NOT_DETERMINED: String = "not determined ${Footnote.F2.tag}"
    public val DECLARE: String = "not visible in the app binary ${Footnote.F3.tag}"
    public val PLATFORM_DEFAULT: String = "platform default ${Footnote.F4.tag}"
    public val PER_DEVICE: String = "per device instance ${Footnote.F5.tag}"
    public val SIGNING_BLOCK: String = "n/a (embedded in APK Signing Block) ${Footnote.F6.tag}"
    public val PIN_CERT_EXTENSION: String = "n/a (pinned by key hash; certificate not in the app) ${Footnote.F7.tag}"
    public val PIN_KEY_SIZE: String = "unknown (only the key hash is in the app) ${Footnote.F7.tag}"

    private val code = Regex("\\[F[1-7]]")

    /** `platform default (Android API 24–35: TLS 1.0–1.3) [F4]`; plain [PLATFORM_DEFAULT] without a range. */
    public fun platformVersions(range: String?): String = when {
        range.isNullOrBlank() -> PLATFORM_DEFAULT
        range.startsWith("API ") -> "platform default (Android $range) ${Footnote.F4.tag}"
        else -> "platform default ($range) ${Footnote.F4.tag}"
    }

    /** True when [cell] carries a footnote code. */
    public fun isFootnoted(cell: String): Boolean = code.containsMatchIn(cell)
}
