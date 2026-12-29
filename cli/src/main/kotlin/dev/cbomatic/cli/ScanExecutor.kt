package dev.cbomatic.cli

import dev.cbomatic.api.RunExit
import dev.cbomatic.engine.runner.AtomicFileWriter
import dev.cbomatic.engine.runner.ChildJvmRunner
import dev.cbomatic.engine.runner.LogSink
import dev.cbomatic.engine.runner.OutputWriteException
import dev.cbomatic.engine.runner.ParentFallback
import dev.cbomatic.engine.runner.ProgressSink
import dev.cbomatic.engine.runner.RunClock
import dev.cbomatic.engine.runner.RunOptions
import dev.cbomatic.engine.runner.RunResult
import dev.cbomatic.engine.runner.TempCleanup
import dev.cbomatic.engine.runner.TtyProgressLine
import dev.cbomatic.engine.runner.UsageException
import dev.cbomatic.outputs.DefaultOutputSuite
import dev.cbomatic.outputs.console.StdoutLine
import dev.cbomatic.outputs.result.ResultLines
import dev.cbomatic.outputs.sanitise.Sanitiser
import dev.cbomatic.outputs.summary.SummaryJson
import java.io.IOException
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.Path

/** Runs a checked [ScanPlan]; returns the exit code (§4.5). */
public fun interface ScanExecutor {
    public fun execute(plan: ScanPlan): Int
}

/** Starts the scan (the child JVM in production); replaceable in tests. */
public fun interface ScanRunner {
    public fun run(options: RunOptions, log: LogSink, progress: ProgressSink): RunResult
}

/**
 * The real `scan` (§8.1, §9.1): output folder rules, the child run, the final folder name, `internal/scan.log`, the
 * `--bundle` zip and the single stdout result line. Logs go to stderr ([ScanLog]); stdout gets exactly one line.
 */
public class DefaultScanExecutor(
    private val console: CliConsole,
    private val clock: RunClock,
    private val cwd: Path,
    private val runner: ScanRunner = ScanRunner { o, log, progress -> ChildJvmRunner(log = log, progress = progress, clock = clock).run(o) },
    private val files: AtomicFileWriter = AtomicFileWriter(),
) : ScanExecutor {
    private val folder = OutputFolder(DefaultOutputSuite().ownedFiles.toSet())

    override fun execute(plan: ScanPlan): Int {
        for (f in plan.splitSet?.pieces ?: listOf(plan.input)) {
            if (!Files.isRegularFile(f) || !Files.isReadable(f)) throw UsageException(ErrorCatalogue.E007, f.fileName?.toString().orEmpty())
        }
        val explicit = plan.output
        if (explicit != null) folder.prepareExplicit(explicit, plan.force)
        try {
            return scan(plan, explicit)
        } finally {
            if (explicit != null && plan.force) folder.removeIfEmpty(explicit, cwd)
        }
    }

    private fun scan(plan: ScanPlan, explicit: Path?): Int {
        val fileName = fileName(plan)
        val outDir = explicit ?: folder.staging(folder.defaultRoot(cwd))
        val log = ScanLog(console, plan.quiet, plan.verbose)
        log.info("CBOMatic ${ToolIdentity.version}: scanning $fileName (as of ${plan.asOf})")
        val progress = TtyProgressLine(console.stderrIsTerminal && !plan.quiet) { console.errRaw(it) }
        val options = runOptions(plan, outDir)
        val result = try {
            runner.run(options, log, progress)
        } finally {
            progress.finish()
        }
        if (result.errorCode == OutputWriteException.CODE) {
            // Exit 3 leaves no outputs (§4.5): the files written before the locked one go too.
            if (explicit == null) TempCleanup.delete(outDir) else folder.discard(outDir)
            throw OutputWriteException(result.errorPath ?: "?")
        }
        val finalDir = if (explicit == null && Files.isDirectory(outDir)) {
            val day = clock.localToday()
            val name = if (result.library) {
                folder.defaultLibraryName(result.appId, result.versionName, fileName, day)
            } else {
                folder.defaultName(result.appId, result.versionCode, fileName, day)
            }
            folder.finishDefault(outDir, name)
        } else {
            outDir
        }
        result.warnings.forEach { log.warn(it) }
        val exit = Extras(plan, options, result, finalDir, log).write()
        val head = result.resultLine
        console.out(if (head == null) StdoutLine.failed(exit) else StdoutLine.complete(head, exit, readMePath(finalDir)))
        if (exit.missing.isNotEmpty()) throw OutputWriteException(exit.missing.joinToString(", "))
        return exit.code
    }

    /**
     * The files the CLI adds to the scan's outputs: the `--bundle` zip, then `internal/scan.log`, which can so name a
     * missing zip. After a finished scan a file that cannot be written gets a `CBM-W011` line and makes the exit 3; the
     * outputs stay (§4.5). The scan wrote those before this was known, so their result line is then restated.
     */
    private inner class Extras(
        private val plan: ScanPlan,
        private val options: RunOptions,
        private val result: RunResult,
        private val dir: Path,
        private val log: ScanLog,
    ) {
        private val finished = result.exitCode in FINISHED_EXITS
        private val bundle = BundleZip.fileName(result.appId, result.versionName, fileName(plan), result.library)
        private var exit = RunExit(result.exitCode, result.exitReasons, library = result.library)

        /** Outputs that could not be restated; each is named once. */
        private val stale = mutableSetOf<String>()

        /** Writes both; returns the final exit, which every output then states. */
        fun write(): RunExit {
            val zipped = plan.bundle && finished && writeBundle()
            log.line(exit.text + if (exit.reasons.isEmpty()) "" else " [${exit.reasons.joinToString(", ")}]")
            if (!Files.isDirectory(dir)) return exit
            val logged = tryWrite(OutputFolder.SCAN_LOG) { it.write(log.text(plan, options).toByteArray(Charsets.UTF_8)) }
            // The zip holds a copy of submission.html, whose result line has just changed.
            if (!logged && zipped) {
                deleteBundle()
                writeBundle()
            }
            return exit
        }

        /** False when there is nothing to zip or the zip could not be written. */
        private fun writeBundle(): Boolean = BundleZip.build(dir.resolve(BundleZip.SUBMISSION))?.let { tryWrite(bundle, it) } ?: false

        private fun deleteBundle() {
            try {
                Files.deleteIfExists(dir.resolve(bundle))
            } catch (_: IOException) {
                log.warn(ErrorCatalogue.notRestated(bundle))
            }
        }

        private fun tryWrite(relative: String, content: (OutputStream) -> Unit): Boolean {
            try {
                files.write(dir, relative, content)
                return true
            } catch (e: OutputWriteException) {
                if (!finished) throw e
                log.warn(ErrorCatalogue.notWritten(relative))
                exit = RunExit(ErrorCatalogue.exit(OutputWriteException.CODE), result.exitReasons + ParentFallback.REASON_OUTPUT_LOCKED, exit.missing + relative, exit.library)
                restate()
                return false
            }
        }

        /** Brings the result line of every written output up to [exit]; a file that is locked too gets a warning. */
        private fun restate() {
            for (path in ResultLines.PATHS + SummaryJson.PATH) {
                val file = path.split('/').fold(dir) { p, part -> p.resolve(part) }
                if (!Files.isRegularFile(file)) continue
                try {
                    files.write(dir, path) { out ->
                        if (path == SummaryJson.PATH) {
                            out.write(SummaryJson.withMissingOutputs(Files.readAllBytes(file), exit, ErrorCatalogue.W011))
                        } else {
                            Files.newInputStream(file).use { ResultLines.restate(path, it, out, exit) }
                        }
                    }
                } catch (_: OutputWriteException) {
                    if (stale.add(path)) log.warn(ErrorCatalogue.notRestated(path))
                }
            }
        }
    }

    private fun fileName(plan: ScanPlan): String = plan.displayName

    private fun runOptions(plan: ScanPlan, outDir: Path): RunOptions = RunOptions(
        input = plan.input,
        outDir = outDir,
        asOf = plan.asOf,
        jobs = plan.jobs,
        timeout = plan.timeout,
        heap = plan.heap,
        effectiveOptions = plan.effectiveOptions,
        limits = plan.settings.limits,
        budgets = plan.settings.budgets,
        objectLimits = plan.settings.objectLimits,
        nonDefaultOptions = plan.settings.nonDefaultOptions,
        gates = plan.gates,
        toolInfo = ToolIdentity.toolInfo(plan.pack.ref),
        thresholds = plan.settings.thresholds,
        tempDirBase = plan.tempDir,
        timestamp = if (plan.reproducible) null else clock.instant(),
        runDate = if (plan.reproducible) null else clock.localToday(),
        supplement = plan.supplement?.supplement,
        policyPath = plan.policyPath,
        splitSet = plan.splitSet,
    )

    /** `<relative out path>/READ-ME-FIRST.txt` (A.10), with the platform separator (`\` on Windows). */
    private fun readMePath(dir: Path): String {
        val base = cwd.toAbsolutePath().normalize()
        val abs = dir.toAbsolutePath().normalize()
        val shown = if (abs.root == base.root) base.relativize(abs) else abs
        return if (shown.toString().isEmpty()) README else shown.resolve(README).toString()
    }

    private companion object {
        const val README = "READ-ME-FIRST.txt"

        /** Exits with outputs (§4.5): the bundle is written for these only. */
        val FINISHED_EXITS = setOf(0, 1, 4, 5)
    }
}

/**
 * The log facade of one scan (§11.4): every line is sanitised for the terminal and kept for `internal/scan.log`;
 * stderr gets warnings (unless `-q`), and the technical lines only with `-v`. Thread-safe (the child's two pumps).
 */
public class ScanLog(private val console: CliConsole, private val quiet: Boolean, private val verbose: Boolean) : LogSink {
    private val lines = mutableListOf<String>()

    /** A technical line (child log, runner): `scan.log`, and stderr with `-v`. */
    @Synchronized
    override fun line(text: String) {
        val t = Sanitiser.terminal(text)
        lines += t
        if (verbose) console.err(t)
    }

    /** A warning (`CBM-W…`): `scan.log` and stderr unless `-q`. */
    @Synchronized
    public fun warn(text: String) {
        val t = Sanitiser.terminal(text)
        lines += t
        if (!quiet) console.err(t)
    }

    /** A short progress note: `scan.log`, and stderr unless `-q`. */
    @Synchronized
    public fun info(text: String) {
        val t = Sanitiser.terminal(text)
        lines += t
        if (!quiet) console.err(t)
    }

    /** `internal/scan.log`: a header (version, input name, as-of, start time in default mode), then every line. */
    @Synchronized
    public fun text(plan: ScanPlan, options: RunOptions): String = buildString {
        append("CBOMatic ").append(ToolIdentity.version).append(" scan.log\n")
        append("input: ").append(Sanitiser.terminal(plan.displayName)).append('\n')
        plan.splitSet?.let { s -> append("split set: ").append(s.pieceNames.joinToString(", ") { Sanitiser.terminal(it) }).append('\n') }
        plan.splitSet?.ignored?.takeIf { it.isNotEmpty() }?.let { i ->
            append("ignored (not base.apk or split_*.apk): ").append(i.joinToString(", ") { Sanitiser.terminal(it) }).append('\n')
        }
        append("as-of: ").append(plan.asOf).append('\n')
        append("started: ").append(options.timestamp?.toString() ?: "reproducible build").append('\n')
        append("non-default options: ").append(options.nonDefaultOptions.ifEmpty { listOf("none") }.joinToString("; ")).append('\n')
        lines.forEach { append(it).append('\n') }
    }
}
