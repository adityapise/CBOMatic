@file:UseSerializers(LocalDateIsoSerializer::class, SortedMapSerializer::class)

package dev.cbomatic.engine.runner

import dev.cbomatic.api.Budgets
import dev.cbomatic.api.Limits
import dev.cbomatic.api.LocalDateIsoSerializer
import dev.cbomatic.api.ObjectLimits
import dev.cbomatic.api.Thresholds
import dev.cbomatic.api.SortedMapSerializer
import dev.cbomatic.api.ToolInfo
import dev.cbomatic.engine.supplement.Supplement
import java.time.LocalDate
import java.util.SortedMap
import kotlinx.serialization.Serializable
import kotlinx.serialization.UseSerializers
import kotlinx.serialization.json.Json

/** The child's job, written by the parent to `<tmp>/job.json` (A.5). Paths use forward slashes. */
@Serializable
public data class ScanJob(
    val schemaVersion: Int = 1,
    val input: String,
    /** SHA-256 of the input, computed once by the parent (owner decision P03a). */
    val inputSha256: String,
    val tempDir: String,
    val outDir: String,
    val asOf: LocalDate,
    val effectiveOptions: SortedMap<String, String>,
    val limits: Limits,
    val budgets: Budgets,
    val objectLimits: ObjectLimits,
    val nonDefaultOptions: List<String>,
    val gates: ExitGates,
    val toolInfo: ToolInfo,
    val thresholds: Thresholds,
    /** Run start (ISO-8601 instant) for the default-mode timestamp; null in tests and with `--reproducible`. */
    val timestamp: String? = null,
    /** Run date for the disclaimer; null in tests and with `--reproducible`. */
    val runDate: LocalDate? = null,
    /** The loaded `--supplement` (assets and file SHA-256); null without one. */
    val supplement: Supplement? = null,
    /** `--policy <path>` (forward slashes); null = the bundled pack. */
    val policyPath: String? = null,
    /** Installed split set (§4.6): every piece (forward slashes); empty for a single input. */
    val pieces: List<String> = emptyList(),
    /** Split set: the name outputs show (folder or first file). */
    val displayName: String? = null,
    /** Split set: folder files that are not pieces. */
    val ignored: List<String> = emptyList(),
    /** Split set: piece file name → SHA-256, computed once by the parent. */
    val pieceSha256: SortedMap<String, String> = sortedMapOf(),
)

/** JSON settings shared by the parent and the child for job, spool and protocol files. */
public object EngineJson {
    public val json: Json = Json {
        encodeDefaults = true
        explicitNulls = true
        ignoreUnknownKeys = false
    }
}
