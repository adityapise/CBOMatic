package dev.cbomatic.cli

import com.github.ajalt.clikt.core.CliktCommand
import com.github.ajalt.clikt.core.Context
import com.github.ajalt.clikt.core.ProgramResult
import com.github.ajalt.clikt.parameters.arguments.argument
import com.github.ajalt.clikt.parameters.arguments.multiple
import com.github.ajalt.clikt.parameters.groups.OptionGroup
import com.github.ajalt.clikt.parameters.groups.provideDelegate
import com.github.ajalt.clikt.parameters.options.default
import com.github.ajalt.clikt.parameters.options.flag
import com.github.ajalt.clikt.parameters.options.multiple
import com.github.ajalt.clikt.parameters.options.option
import com.github.ajalt.clikt.parameters.types.choice
import dev.cbomatic.api.CodeMeanings

/** `--format`, `--submission-columns`, … (A.6 "Output"). */
public class OutputOptions : OptionGroup(name = "Output") {
    public val output: String? by option(
        "-o", "--output", metavar = "DIR",
        help = "Output folder (must not exist or be empty). Default: ./cbomatic-out/<appId>_<versionCode>_<yyyyMMdd>[_n]; AAR or JAR: <name>[_<version>]_<yyyyMMdd>[_n]",
    )
    public val force: Boolean by option("--force", help = "Overwrite CBOMatic's own files in DIR; fails if DIR has others").flag()
    public val bundle: Boolean by option("--bundle", help = "Also write <appId>_<versionName>_cbom.zip of submission/; AAR or JAR: <name>[_<version>]_cbom.zip").flag()
    public val format: List<String> by option(
        "--format", metavar = "LIST",
        help = "cdx,csv,appendix-t,submission-html,report-html,report-md,findings,summary,all (default all), rbi and xlsx (not part of all); aliases md, html; repeatable",
    ).multiple()
    public val submissionColumns: String by option("--submission-columns", help = "Extra CBOMatic columns in submission CSVs (default table9)")
        .choice("table9", "full").default("table9")
    public val appendixT: String by option("--appendix-t", help = "SBI form layout (default summary)").choice("summary", "per-asset").default("summary")
    public val spec: String by option("--spec", metavar = "1.7", help = "CycloneDX version (only 1.7 in v0.1)").default("1.7")
    public val reproducible: Boolean by option("--reproducible", help = "Byte-identical outputs (except scan.log); needs --as-of").flag()
    public val asOf: String? by option("--as-of", metavar = "DATE", help = "Evaluation date for expiry and freshness rules (default: today, UTC)")
}

/** A.6 "Gating". */
public class GatingOptions : OptionGroup(name = "Gating") {
    public val failOn: String by option("--fail-on", metavar = "LEVEL", help = "none|info|low|medium|high|critical: exit 1 if any rule hit is at or above (default none)")
        .default("none")
    public val failOnCoverage: String by option(
        "--fail-on-coverage", metavar = "LEVEL",
        help = "none|reduced|minimal: exit 5 if coverage is at or worse than this (default minimal)",
    ).default("minimal")
    public val allowPartial: Boolean by option("--allow-partial", help = "Do not exit 4 for a partial scan (reason still in summary.json)").flag()
}

/** A.6 "Policy". */
public class PolicyOptions : OptionGroup(name = "Policy") {
    public val policy: String by option("--policy", metavar = "default|PATH", help = "Rule pack (a PATH is marked \"custom policy\" in every output)")
        .default("default")
    public val includeCapabilities: Boolean by option("--include-capabilities", help = "Also list library capabilities as CBOM assets (never in Table 9)").flag()
}

/** A.6 "Subject (SDK in a host app)". */
public class SubjectOptions : OptionGroup(name = "Subject (SDK in a host app)") {
    public val packages: List<String> by option("--subject-packages", metavar = "LIST", help = "Package prefixes of the SDK under analysis; repeatable").multiple()
    public val only: Boolean by option("--subject-only", help = "Drop assets used only outside those packages").flag()
    public val name: String? by option("--subject-name", metavar = "NAME", help = "-> metadata.component.name and Table 8 \"Model Name\"; also names an AAR or JAR")
    public val version: String? by option("--subject-version", metavar = "VER", help = "-> metadata.component.version and Table 8 \"Version\"; also the version of an AAR or JAR")
}

/** A.6 "Product facts (CLI > supplement > default)"; each flag names its target field (§9.1). */
public class ProductOptions : OptionGroup(name = "Product facts (CLI > supplement > default)") {
    public val supplement: String? by option(
        "--supplement", metavar = "FILE",
        help = "Supplement YAML (product: and assets:); start from examples/supplement.example.yaml",
    )
    public val supplier: String? by option(
        "--supplier", "--vendor", metavar = "NAME",
        help = "-> metadata.supplier and Table 8 \"Vendor & Origin Information\" (alias --vendor)",
    )
    public val author: String? by option("--author", metavar = "NAME", help = "-> metadata.authors and SBI \"Author of CBOM data\"")
    public val origin: String? by option("--origin", metavar = "TEXT", help = "-> Table 8 \"Vendor & Origin Information\" (origin part)")
    public val license: String? by option("--license", metavar = "TEXT", help = "-> Table 8 \"License Information\"")
    public val artefactRole: String by option("--artefact-role", metavar = "ROLE", help = "shipped|pre-protection|pre-play|unknown (default unknown)")
        .choice("shipped", "pre-protection", "pre-play", "unknown").default("unknown")
    public val appSigningCert: String? by option(
        "--app-signing-cert-sha256", metavar = "HEX",
        help = "Play app-signing certificate (declared) -> Table 8 product identity rows",
    )
}

/** A.6 "Limits" (§4.7); values are checked with the A.6 value syntax. */
public class LimitOptions : OptionGroup(name = "Limits") {
    public val maxInflated: String? by option("--max-inflated", metavar = "SIZE", help = "Total bytes inflated (4g)")
    public val maxEntry: String? by option("--max-entry", metavar = "SIZE", help = "Per entry (512m)")
    public val maxDex: String? by option("--max-dex", metavar = "SIZE", help = "Per DEX file (64m)")
    public val maxRatio: String? by option("--max-ratio", metavar = "N", help = "Compression ratio for entries over 1 MB (200)")
    public val maxEntries: String? by option("--max-entries", metavar = "N", help = "Entry count (300000)")
    public val maxDepth: String? by option("--max-depth", metavar = "N", help = "Nesting depth (3)")
    public val maxPbMessages: String? by option("--max-pb-messages", metavar = "N", help = "Protobuf messages per file (2000000)")
    public val maxPoolStrings: String? by option("--max-pool-strings", metavar = "N", help = "Strings per AXML/ARSC/DEX pool (1000000)")
    public val forceAnomalous: Boolean by option("--force-anomalous", help = "Scan an archive Android would refuse (coverage at most REDUCED)").flag()

    /** Option name (without `--`) → value text, for the limits given on the command line. */
    public fun given(): Map<String, String> = listOfNotNull(
        maxInflated?.let { "max-inflated" to it }, maxEntry?.let { "max-entry" to it }, maxDex?.let { "max-dex" to it },
        maxRatio?.let { "max-ratio" to it }, maxEntries?.let { "max-entries" to it }, maxDepth?.let { "max-depth" to it },
        maxPbMessages?.let { "max-pb-messages" to it }, maxPoolStrings?.let { "max-pool-strings" to it },
    ).toMap()
}

/** A.6 "Runtime". */
public class RuntimeOptions : OptionGroup(name = "Runtime") {
    public val jobs: String? by option("--jobs", metavar = "N", help = "Parallel workers (min(cores,4))")
    public val timeout: String by option("--timeout", metavar = "DURATION", help = "Kill the scan after this long, e.g. 90s, 10m; 0 disables (10m)").default("10m")
    public val tempDir: String? by option("--temp-dir", metavar = "DIR", help = "Folder for the scan's private temp files")
    public val quiet: Boolean by option("-q", "--quiet", help = "Only errors on stderr").flag()
    public val verbose: Boolean by option("-v", "--verbose", help = "Also the technical log on stderr").flag()
}

/** `cbomatic scan <input> [options]` (§9.1, A.6). Parsing only; [ScanPlanner] checks values and [executor] runs it. */
public class ScanCommand(private val planner: ScanPlanner, private val executor: ScanExecutor) : CliktCommand(name = "scan") {
    private val inputs: List<String> by argument(
        "input",
        help = "APK, .apks set, AAB, AAR or JAR; or an installed split set: a folder with base.apk and split_*.apk, or those files one by one",
    ).multiple(required = true)
    public val outputOptions: OutputOptions by OutputOptions()
    public val gatingOptions: GatingOptions by GatingOptions()
    public val policyOptions: PolicyOptions by PolicyOptions()
    public val subjectOptions: SubjectOptions by SubjectOptions()
    public val productOptions: ProductOptions by ProductOptions()
    public val limitOptions: LimitOptions by LimitOptions()
    public val runtimeOptions: RuntimeOptions by RuntimeOptions()

    override fun help(context: Context): String =
        "Scan an APK, .apks set, AAB, AAR, JAR or installed split set and write a CycloneDX 1.7 CBOM, CERT-In Table 9 CSVs, an SBI Appendix-T form and reports. " +
            "Offline; nothing leaves this machine."

    override fun helpEpilog(context: Context): String =
        "Heap of the scan process: environment variable CBOMATIC_HEAP (default 2g).\n\n" +
            "Exit codes: " + CodeMeanings.exitCodes.joinToString("; ") { "$it - ${CodeMeanings.exitLabel(it)}" } + "."

    override fun run() {
        val plan = planner.plan(this, inputs)
        val code = executor.execute(plan)
        if (code != 0) throw ProgramResult(code)
    }
}
