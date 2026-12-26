package dev.cbomatic.engine.runner

import dev.cbomatic.api.PackRef
import dev.cbomatic.api.ToolInfo
import dev.cbomatic.engine.config.EngineDefaults
import dev.cbomatic.engine.config.EngineSettings
import java.nio.file.Path
import java.time.Duration
import java.time.LocalDate

object TestOptions {
    val asOf: LocalDate = LocalDate.of(2027, 4, 16)

    val defaults: EngineDefaults = EngineDefaults.bundled()

    val tool = ToolInfo("0.1.0-test", null, PackRef("default", "2027.04.0", asOf, asOf.plusMonths(6), false), asOf, asOf)

    fun run(
        input: Path,
        out: Path,
        timeout: Duration? = null,
        heap: String? = null,
        jobs: Int = 2,
        settings: EngineSettings = defaults.settings(),
        gates: ExitGates = ExitGates(),
        options: Map<String, String> = emptyMap(),
    ) = RunOptions(
        input, out, asOf, jobs, timeout, heap, options.toSortedMap(), settings.limits, settings.budgets, settings.objectLimits,
        settings.nonDefaultOptions, gates, tool, settings.thresholds,
    )
}
