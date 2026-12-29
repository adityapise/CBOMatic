package dev.cbomatic.cli

import dev.cbomatic.api.ProductOptionKeys
import dev.cbomatic.engine.config.EngineDefaults
import dev.cbomatic.engine.config.EngineSettings
import dev.cbomatic.engine.ingest.SplitSetInput
import dev.cbomatic.engine.policy.LoadedPack
import dev.cbomatic.engine.policy.RuleYamlLoader
import dev.cbomatic.engine.runner.ExitGates
import dev.cbomatic.engine.runner.FailOn
import dev.cbomatic.engine.runner.FailOnCoverage
import dev.cbomatic.engine.runner.OptionKeys
import dev.cbomatic.engine.runner.RunClock
import dev.cbomatic.engine.runner.RunOptions
import dev.cbomatic.engine.runner.UsageException
import dev.cbomatic.engine.supplement.LoadedSupplement
import dev.cbomatic.engine.supplement.SupplementLoader
import dev.cbomatic.outputs.DefaultOutputSuite
import java.nio.file.InvalidPathException
import java.nio.file.Path
import java.time.Duration
import java.time.LocalDate
import java.time.format.DateTimeParseException
import java.util.SortedMap

/** Everything one `scan` needs after the options were checked. Paths are as the user gave them (resolved against cwd). */
public data class ScanPlan(
    val input: Path,
    /** `-o DIR`; null = the default folder under `./cbomatic-out/` (§8.1). */
    val output: Path?,
    val force: Boolean,
    val bundle: Boolean,
    /** `--format` tokens after aliases; null = all. */
    val formats: Set<String>?,
    val asOf: LocalDate,
    val reproducible: Boolean,
    /** What goes into `RunInfo.effectiveOptions` (and so the serial-number hash): no paths, product values resolved. */
    val effectiveOptions: SortedMap<String, String>,
    val settings: EngineSettings,
    val gates: ExitGates,
    val jobs: Int,
    val timeout: Duration?,
    val heap: String?,
    val tempDir: Path?,
    val quiet: Boolean,
    val verbose: Boolean,
    val supplement: LoadedSupplement?,
    val pack: LoadedPack,
    /** `--policy PATH`; null for the bundled pack. */
    val policyPath: Path?,
    /** An installed split set (§4.6); then [input] is the first path given. */
    val splitSet: SplitSetInput? = null,
) {
    /** The input name the log, the default output folder and the bundle show. */
    val displayName: String get() = splitSet?.displayName ?: input.fileName?.toString().orEmpty()
}

/**
 * Checks and resolves the `scan` options (A.6 value syntax, §9.1). Every bad value is `CBM-E012` "<option>: <problem>";
 * a bad supplement is `CBM-E009`, a bad policy pack `CBM-E011`. Product facts follow CLI flag > supplement `product:` >
 * default (§8.5). Paths never enter the effective options (§8.10 rule 4).
 */
public class ScanPlanner(
    private val clock: RunClock,
    private val cwd: Path,
    private val env: (String) -> String?,
    private val defaults: EngineDefaults = EngineDefaults.bundled(),
) {
    public fun plan(cmd: ScanCommand, inputTexts: List<String>): ScanPlan {
        val o = cmd.outputOptions
        val g = cmd.gatingOptions
        val p = cmd.policyOptions
        val s = cmd.subjectOptions
        val pr = cmd.productOptions
        val r = cmd.runtimeOptions
        if (o.spec != SPEC) bad("--spec", if (o.spec == "1.6") "CycloneDX 1.6 output arrives in v0.2; v0.1 writes 1.7 only" else "only 1.7 is supported")
        val asOf = o.asOf?.let { date(it) }
        if (o.reproducible && asOf == null) bad("--reproducible", "needs --as-of YYYY-MM-DD so the outputs do not depend on the day of the run")
        val formats = formats(o.format)
        val packages = list(s.packages)
        val gates = ExitGates(FailOn.parse(g.failOn), FailOnCoverage.parse(g.failOnCoverage), g.allowPartial)
        val jobs = r.jobs?.let { count("--jobs", it) } ?: RunOptions.defaultJobs()
        val timeout = duration(r.timeout)
        val heap = env(HEAP_ENV)?.trim()?.takeIf { it.isNotEmpty() }
        if (heap != null && !heapPattern.matches(heap)) bad(HEAP_ENV, "must look like 2g or 3072m")
        val settings = limits(cmd.limitOptions.given())
        val cliCert = pr.appSigningCert?.let { SupplementLoader.normaliseSha256(it) ?: bad("--app-signing-cert-sha256", "must be 64 hex characters (colons allowed)") }
        val inputs = inputTexts.map { path("input", it) }
        val input = inputs.first()
        val tempDir = r.tempDir?.let { path("--temp-dir", it) }
        val output = o.output?.let { path("--output", it) }
        val supplement = pr.supplement?.let { SupplementLoader.load(path("--supplement", it)) }
        val policyPath = if (p.policy == RuleYamlLoader.DEFAULT) null else path("--policy", p.policy)
        val pack = policyPath?.let { RuleYamlLoader.fromPath(it) } ?: RuleYamlLoader.bundled()
        val sp = supplement?.product
        val effective = sortedMapOf(
            "allow-partial" to g.allowPartial.toString(),
            "appendix-t" to o.appendixT,
            OptionKeys.ARTEFACT_ROLE to pr.artefactRole,
            "bundle" to o.bundle.toString(),
            "fail-on" to g.failOn,
            "fail-on-coverage" to g.failOnCoverage,
            OptionKeys.FORCE_ANOMALOUS to cmd.limitOptions.forceAnomalous.toString(),
            OptionKeys.FORMAT to (formats?.joinToString(",") ?: ALL),
            OptionKeys.INCLUDE_CAPABILITIES to p.includeCapabilities.toString(),
            OptionKeys.POLICY to if (policyPath == null) RuleYamlLoader.DEFAULT else CUSTOM,
            OptionKeys.REPRODUCIBLE to o.reproducible.toString(),
            "spec" to SPEC,
            ProductOptionKeys.SUBMISSION_COLUMNS to o.submissionColumns,
            OptionKeys.SUBJECT_ONLY to s.only.toString(),
            "timeout" to r.timeout.trim(),
        )
        if (packages.isNotEmpty()) effective[OptionKeys.SUBJECT_PACKAGES] = packages.joinToString(",")
        s.name?.let { effective[OptionKeys.SUBJECT_NAME] = it }
        s.version?.let { effective[OptionKeys.SUBJECT_VERSION] = it }
        // §8.5 precedence: CLI flag > supplement product: > default (none).
        fun product(key: String, cli: String?, declared: String?) {
            (cli?.takeIf { it.isNotBlank() } ?: declared)?.let { effective[key] = it }
        }
        product(ProductOptionKeys.SUPPLIER, pr.supplier, sp?.supplier)
        product(ProductOptionKeys.AUTHOR, pr.author, sp?.author)
        product(ProductOptionKeys.ORIGIN, pr.origin, sp?.origin)
        product(ProductOptionKeys.LICENSE, pr.license, sp?.license)
        product(ProductOptionKeys.PRODUCT_NAME, s.name, sp?.name)
        product(ProductOptionKeys.PRODUCT_VERSION, s.version, sp?.version)
        product(ProductOptionKeys.APP_SIGNING_CERT, cliCert, sp?.appSigningCertSha256)
        // §4.6: a folder, or several files, is an installed split set; one file is checked later by the executor.
        val splitSet = SplitSetInput.resolve(inputs)
        return ScanPlan(
            input = input, output = output, force = o.force, bundle = o.bundle, formats = formats,
            asOf = clock.asOf(asOf), reproducible = o.reproducible, effectiveOptions = effective, settings = settings, gates = gates,
            jobs = jobs, timeout = timeout, heap = heap, tempDir = tempDir, quiet = r.quiet, verbose = r.verbose,
            supplement = supplement, pack = pack, policyPath = policyPath, splitSet = splitSet,
        )
    }

    private fun path(option: String, text: String): Path = try {
        cwd.resolve(text)
    } catch (_: InvalidPathException) {
        bad(option, "not a valid path")
    }

    /**
     * `--format` (A.6): repeatable and comma lists, aliases, duplicates removed, order ignored; null = all. `rbi` and `xlsx` are
     * not part of `all`: `all,rbi` gives the full list with `rbi` added.
     */
    private fun formats(values: List<String>): Set<String>? {
        val tokens = list(values).map { aliases[it] ?: it }
        tokens.firstOrNull { it != ALL && it !in DefaultOutputSuite.FORMATS && it !in DefaultOutputSuite.OPT_IN }?.let { bad("--format", "unknown value '$it' (use ${FORMAT_HELP})") }
        val optIn = tokens.filter { it in DefaultOutputSuite.OPT_IN }
        return when {
            tokens.isEmpty() -> null
            ALL !in tokens -> tokens.toSortedSet()
            optIn.isEmpty() -> null
            else -> (DefaultOutputSuite.FORMATS + optIn).toSortedSet()
        }
    }

    private fun limits(given: Map<String, String>): EngineSettings {
        val byName = EngineDefaults.KEYS.associateBy { it.optionName }
        for ((name, text) in given) {
            val key = byName.getValue(name)
            if (EngineDefaults.parse(key, text.trim()) == null) bad("--$name", "bad value '$text' (see the value syntax in cbomatic scan --help)")
        }
        return defaults.settings(given)
    }

    private fun date(text: String): LocalDate {
        if (!datePattern.matches(text)) bad("--as-of", "must be a date YYYY-MM-DD")
        return try {
            LocalDate.parse(text)
        } catch (_: DateTimeParseException) {
            bad("--as-of", "must be a date YYYY-MM-DD")
        }
    }

    private fun duration(text: String): Duration? {
        val t = text.trim()
        if (t == "0") return null
        val m = durationPattern.matchEntire(t) ?: bad("--timeout", "must look like 90s, 10m or 1h (0 disables)")
        val n = m.groupValues[1].toLongOrNull() ?: bad("--timeout", "too large")
        val d = when (m.groupValues[2]) {
            "s" -> Duration.ofSeconds(n)
            "m" -> Duration.ofMinutes(n)
            else -> Duration.ofHours(n)
        }
        return d.takeUnless { it.isZero }
    }

    private fun count(option: String, text: String): Int =
        text.trim().takeIf { countPattern.matches(it) }?.toIntOrNull()?.takeIf { it >= 1 } ?: bad(option, "must be a whole number of at least 1")

    public companion object {
        public const val SPEC: String = "1.7"
        public const val ALL: String = "all"
        public const val CUSTOM: String = "custom"
        public const val HEAP_ENV: String = "CBOMATIC_HEAP"
        private const val FORMAT_HELP = "cdx, csv, appendix-t, submission-html, report-html, report-md, findings, summary, all, rbi and xlsx (not part of all)"
        private val aliases = mapOf("md" to "report-md", "html" to "report-html")
        private val datePattern = Regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
        private val durationPattern = Regex("^([0-9]+)(s|m|h)$")
        private val countPattern = Regex("^[0-9]+$")
        private val heapPattern = Regex("^[1-9][0-9]*[mMgG]$")

        /** Repeatable and comma-separated values (A.6): trimmed, empty parts dropped, duplicates removed, sorted. */
        public fun list(values: List<String>): List<String> =
            values.flatMap { it.split(',') }.map { it.trim() }.filter { it.isNotEmpty() }.distinct().sorted()

        /** `CBM-E012` "<option>: <problem>" (§9.2). */
        public fun bad(option: String, problem: String): Nothing = throw UsageException(ErrorCatalogue.E012, "$option: $problem")
    }
}
