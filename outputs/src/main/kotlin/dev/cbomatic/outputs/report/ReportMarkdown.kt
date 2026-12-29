package dev.cbomatic.outputs.report

import dev.cbomatic.api.Inventory
import dev.cbomatic.outputs.Utf8Out
import dev.cbomatic.outputs.csv.Disclaimer
import dev.cbomatic.outputs.csv.OutputContext
import java.io.OutputStream

/**
 * `internal/report.md` (DESIGN §8.8, A.10). Headings are the fixed A.10 texts. Markdown rules (§11.2):
 * input-derived text appears only in inline code spans or fenced blocks; rule-pack texts are escaped prose; the
 * writer emits no links and no images. UTF-8, LF. The content is [ReportBody], shared with `report.html`.
 *
 * Line 1 is the coverage line with the confidential banner (§8.8 "First line"); the A.10 title follows it.
 */
public object ReportMarkdown {
    public const val PATH: String = "internal/report.md"

    /** Version of the "Method and limits" text; change it with the text. */
    public const val METHOD_VERSION: Int = 1

    /** The fixed "Method and limits" section body (§8.8): identical in every report of this version. */
    public val METHOD_AND_LIMITS: String = """
        |Method and limits, text version $METHOD_VERSION.
        |
        |- CBOMatic performs static analysis of the binary artefact (APK, `.apks` set or AAB). It does not run the app, does not decompile it to source and does not observe network traffic.
        |- Usage kinds: CALLED means the app's code calls a crypto API with this algorithm; CONFIG means a configuration file (for example the network security config) selects it; CAPABILITY means a library contains it, which is not evidence that the app uses it. Counts and tables cover CALLED and CONFIG only.
        |- Coverage states how much of the code was analysed (share of code bytes, with signals such as protectors, frameworks and code loaded at runtime). When coverage is not FULL, the inventory is a lower bound.
        |- Values that cannot be seen in the binary are marked with footnotes [F1] to [F7] in the CSV files; vendor statements from the supplement file are marked as declared.
        |- Quantum-vulnerability findings are not CVEs. Status and quantum status follow the rule pack named in the disclaimer and the evaluation date.
        |- This report is an inventory aid, not an audit opinion or a certification.
    """.trimMargin()

    /** [METHOD_AND_LIMITS] for an AAR or JAR. */
    public val LIBRARY_METHOD_AND_LIMITS: String = METHOD_AND_LIMITS
        .replace("binary artefact (APK, `.apks` set or AAB)", "library file (AAR or JAR); its class files are converted to DEX in memory")
        .replace("does not run the app,", "does not run the library,")
        .replace("means the app's code calls", "means the library's code calls")
        .replace(
            "CAPABILITY means a library contains it, which is not evidence that the app uses it.",
            "CAPABILITY: The code is in this library. The scan found no call that uses it.",
        )
        .replace("Values that cannot be seen in the binary are", "Values that cannot be seen in the library file are")

    /** The confidential banner of the first line (§8.8). */
    public const val BANNER: String = "Confidential: contains security-sensitive information"

    /** Writes the file to [out], section by section. */
    public fun write(ctx: OutputContext, out: OutputStream): Unit = Utf8Out.write(out) { ReportBody(ctx, MarkdownMarkup(it)).render() }

    public fun text(ctx: OutputContext): String = buildString { ReportBody(ctx, MarkdownMarkup(this)).render() }

    /** The coverage line (report line 1). */
    public fun coverageLine(inv: Inventory): String = "> ${coverageText(inv)}"

    /** The coverage line without the Markdown quote marker (also the first line of `report.html`). */
    public fun coverageText(inv: Inventory): String = "Coverage: ${inv.coverage.level} (${Disclaimer.share(inv)}% of code bytes) · $BANNER"
}
