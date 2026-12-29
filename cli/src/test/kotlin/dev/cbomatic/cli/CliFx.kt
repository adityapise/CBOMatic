package dev.cbomatic.cli

import dev.cbomatic.engine.runner.ChildJvmRunner
import dev.cbomatic.engine.runner.ChildLauncher
import dev.cbomatic.engine.runner.DefaultChildLauncher
import dev.cbomatic.engine.runner.RunClock
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.time.Instant
import java.time.ZoneId

/** Test helpers for the CLI: a recording console, a fixed clock, a capturing scan executor, fixture paths. */
object CliFx {
    /** 2027-04-16 09:30 UTC; local date in Asia/Kolkata the same day. */
    val NOW: Instant = Instant.parse("2027-04-16T09:30:00Z")
    val clock = RunClock({ 0L }, { ZoneId.of("Asia/Kolkata") }, { NOW })

    class Recorded {
        val out = StringBuilder()
        val err = StringBuilder()
        val console = CliConsole({ synchronized(out) { out.append(it) } }, { synchronized(err) { err.append(it) } })
        val outLines: List<String> get() = out.toString().split('\n').dropLast(1)
        val errText: String get() = err.toString()
    }

    /** Runs the CLI with a capturing executor; returns (exit, recorded output, captured plan or null). */
    fun plan(cwd: Path, vararg args: String, env: Map<String, String> = emptyMap()): Triple<Int, Recorded, ScanPlan?> {
        val rec = Recorded()
        var captured: ScanPlan? = null
        val code = Cli(rec.console, clock, cwd, { env[it] }, ScanExecutor { p ->
            captured = p
            0
        }).run(arrayOf(*args))
        return Triple(code, rec, captured)
    }

    /**
     * Runs the CLI with the real executor (child JVM from the test class path, started by [launcher]). Every CBOM below
     * [cwd] must then be valid.
     */
    fun real(cwd: Path, vararg args: String, launcher: ChildLauncher = DefaultChildLauncher): Pair<Int, Recorded> =
        unchecked(cwd, *args, launcher = launcher).also { CbomCheck.assertAllValid(cwd) }

    /** As [real] without the schema check: for a JVM whose heap is measured (`ParentHeapTest`), which checks it later. */
    fun unchecked(cwd: Path, vararg args: String, launcher: ChildLauncher = DefaultChildLauncher): Pair<Int, Recorded> {
        val rec = Recorded()
        val runner = ScanRunner { o, log, progress ->
            ChildJvmRunner(launcher = launcher, log = log, progress = progress, clock = clock).run(o)
        }
        val executor = DefaultScanExecutor(rec.console, clock, cwd, runner)
        return withLibraryScan(launcher === OpenLibraryScan) { Cli(rec.console, clock, cwd, { null }, executor).run(arrayOf(*args)) } to rec
    }

    /** Repository root (tests run with the module folder as working directory). */
    val repoRoot: Path by lazy {
        var p: Path = Paths.get("").toAbsolutePath()
        while (!Files.exists(p.resolve("settings.gradle.kts"))) p = requireNotNull(p.parent) { "repo root not found" }
        p
    }

    /** The smallest prebuilt zoo APK (A.11). */
    val smallApk: Path get() = repoRoot.resolve("fixtures").resolve("bin").resolve("zoo-java-r8.apk")
    val kotlinApk: Path get() = repoRoot.resolve("fixtures").resolve("bin").resolve("zoo-kotlin-r8.apk")
}
