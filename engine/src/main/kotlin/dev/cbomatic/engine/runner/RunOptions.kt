package dev.cbomatic.engine.runner

import dev.cbomatic.api.AnalysisOptions
import dev.cbomatic.api.Budgets
import dev.cbomatic.api.CbomaticInternalException
import dev.cbomatic.api.Limits
import dev.cbomatic.api.ObjectLimits
import dev.cbomatic.api.Thresholds
import dev.cbomatic.api.Severity
import dev.cbomatic.api.ToolInfo
import dev.cbomatic.engine.ingest.SplitSetInput
import dev.cbomatic.engine.supplement.Supplement
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.time.Instant
import java.time.LocalDate
import java.util.SortedMap
import kotlinx.serialization.Serializable

/** A usage or input error with a stable `CBM-E` code; exit 2 (§4.5). */
public class UsageException(public val code: String, message: String) : RuntimeException("$code: $message")

/** Everything the parent needs to run one scan. The CLI builds it; [validate] checks it. */
public data class RunOptions(
    val input: Path,
    val outDir: Path,
    val asOf: LocalDate,
    /** `--jobs`, at least 1. */
    val jobs: Int,
    /** `--timeout`; null or zero disables it. */
    val timeout: Duration?,
    /** From `CBOMATIC_HEAP`; null means the default. */
    val heap: String?,
    val effectiveOptions: SortedMap<String, String>,
    val limits: Limits,
    val budgets: Budgets,
    val objectLimits: ObjectLimits,
    /** Sorted `name=value` list from [dev.cbomatic.engine.config.EngineSettings]. */
    val nonDefaultOptions: List<String>,
    val gates: ExitGates,
    val toolInfo: ToolInfo,
    val thresholds: Thresholds,
    /** `--temp-dir`; null = the platform default (§11.3). */
    val tempDirBase: Path? = null,
    /** Run start from `RunClock` (CBOM `metadata.timestamp`, `summary.json`); ignored with `--reproducible`. */
    val timestamp: Instant? = null,
    /** Run date for the disclaimer (from `RunClock`); ignored with `--reproducible`. */
    val runDate: LocalDate? = null,
    /** `--supplement` after [dev.cbomatic.engine.supplement.SupplementLoader] (assets part; product is in [effectiveOptions]). */
    val supplement: Supplement? = null,
    /** `--policy <path>`; null = the bundled pack. Never in [effectiveOptions] (no paths in outputs, §8.10 rule 4). */
    val policyPath: Path? = null,
    /** An installed split set (§4.6); then [input] is its first piece and is not read on its own. */
    val splitSet: SplitSetInput? = null,
) {
    /** The input name every output shows: the file name, or the split set's [SplitSetInput.displayName]. */
    val displayName: String get() = splitSet?.displayName ?: input.fileName?.toString().orEmpty()

    /** The child heap: [heap] or 2g; must match `^[1-9][0-9]*[mMgG]$` (A.5). */
    val childHeap: String get() = heap ?: DEFAULT_HEAP

    /** `--force-anomalous`, from [effectiveOptions]. */
    val forceAnomalous: Boolean get() = effectiveOptions[OptionKeys.FORCE_ANOMALOUS].toBoolean()

    /** Throws [UsageException] (`CBM-E012`) for a bad value and `CBM-E007` for a missing input. */
    public fun validate() {
        if (!heapPattern.matches(childHeap)) throw UsageException("CBM-E012", "CBOMATIC_HEAP must look like 2g or 3072m")
        if (jobs < 1) throw UsageException("CBM-E012", "--jobs must be at least 1")
        if (timeout != null && timeout.isNegative) throw UsageException("CBM-E012", "--timeout must not be negative")
        for (f in splitSet?.pieces ?: listOf(input)) {
            if (!Files.isRegularFile(f) || !Files.isReadable(f)) throw UsageException("CBM-E007", f.fileName?.toString().orEmpty())
        }
    }

    public companion object {
        public const val DEFAULT_HEAP: String = "2g"
        private val heapPattern = Regex("^[1-9][0-9]*[mMgG]$")

        /** `min(availableProcessors, 4)` (A.5). */
        public fun defaultJobs(): Int = minOf(Runtime.getRuntime().availableProcessors(), MAX_DEFAULT_JOBS)

        private const val MAX_DEFAULT_JOBS = 4
    }
}

/** `--fail-on`, `--fail-on-coverage` and `--allow-partial` (A.6). */
@Serializable
public data class ExitGates(
    val failOn: Severity? = null,
    val failOnCoverage: FailOnCoverage = FailOnCoverage.DEFAULT,
    val allowPartial: Boolean = false,
)

/** Option keys the child reads from `effectiveOptions`. */
public object OptionKeys {
    public const val JOBS: String = "jobs"
    public const val SUBJECT_PACKAGES: String = "subject-packages"
    public const val SUBJECT_ONLY: String = "subject-only"
    public const val FORCE_ANOMALOUS: String = "force-anomalous"
    public const val ARTEFACT_ROLE: String = "artefact-role"
    public const val APP_SIGNING_CERT: String = "app-signing-cert-sha256"
    public const val SUBJECT_NAME: String = "subject-name"
    public const val SUBJECT_VERSION: String = "subject-version"
    public const val REPRODUCIBLE: String = "reproducible"
    public const val FORMAT: String = "format"
    public const val POLICY: String = "policy"
    public const val INCLUDE_CAPABILITIES: String = "include-capabilities"

    private const val ALL = "all"
    private val aliases = mapOf("md" to "report-md", "html" to "report-html")

    /** The analysis options of the child from `effectiveOptions`. */
    public fun analysisOptions(opts: Map<String, String>): AnalysisOptions = AnalysisOptions(
        subjectPackages = opts[SUBJECT_PACKAGES]?.split(',')?.filter { it.isNotEmpty() }?.distinct()?.sorted() ?: emptyList(),
        subjectOnly = opts[SUBJECT_ONLY].toBoolean(),
        forceAnomalous = opts[FORCE_ANOMALOUS].toBoolean(),
        artefactRole = opts[ARTEFACT_ROLE] ?: "unknown",
        appSigningCertSha256 = opts[APP_SIGNING_CERT],
    )

    /** `--format` tokens (comma list, A.6) with aliases resolved; null for "all" or no option. The CLI rejects unknown tokens. */
    public fun formats(value: String?): Set<String>? {
        if (value == null) return null
        val tokens = value.split(',').map { it.trim() }.filter { it.isNotEmpty() }.map { aliases[it] ?: it }.toSortedSet()
        return if (tokens.isEmpty() || ALL in tokens) null else tokens
    }
}

internal fun internalError(message: String): Nothing = throw CbomaticInternalException("CBM-E000", message)
