package dev.cbomatic.engine.runner

import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.CodeMeanings
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageNotes
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.Hashing
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.ModelOrder.sortedDistinct
import dev.cbomatic.api.RunExit
import dev.cbomatic.engine.ingest.Ingest
import dev.cbomatic.engine.ingest.IngestException
import dev.cbomatic.engine.ingest.SplitSetInput
import java.io.BufferedReader
import java.io.IOException
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.util.SortedMap
import java.util.concurrent.TimeUnit
import kotlinx.serialization.Serializable

/** How the child ended, as the parent sees it (A.5 table). */
public enum class ChildOutcome { OK, OOM, TIMED_OUT, CRASHED }

/** What [ChildJvmRunner.run] reports to the CLI. */
public data class RunResult(
    val exitCode: Int,
    val exitReasons: List<String>,
    val outcome: ChildOutcome,
    val warnings: List<String>,
    /** The stdout result line up to the coverage (A.10); the CLI adds exit and path. Null after `PARENT_FALLBACK_FAILED`. */
    val resultLine: String? = null,
    /** App id and version name from the manifest (for the `--bundle` zip name); null when unknown. */
    val appId: String? = null,
    val versionName: String? = null,
    /** Version code from the manifest (default output folder name, §8.1); null when unknown. */
    val versionCode: Long? = null,
    /** `CBM-E010` when an output file stayed locked (exit 3); null otherwise. */
    val errorCode: String? = null,
    /** The relative output path [errorCode] is about. */
    val errorPath: String? = null,
    /** The input is an AAR or JAR. */
    val library: Boolean = false,
)

/** Starts the child JVM; replaceable in tests. Returns the started process. */
public fun interface ChildLauncher {
    public fun start(argsFile: Path, tempDir: Path): Process
}

/** Same `java` binary as the parent (§4.4): `ProcessHandle.current().info().command()`, else `java.home`. */
public object DefaultChildLauncher : ChildLauncher {
    public fun javaBinary(): String = ProcessHandle.current().info().command().orElseGet {
        val exe = if (System.getProperty("os.name").startsWith("Windows")) "java.exe" else "java"
        Paths.get(System.getProperty("java.home"), "bin", exe).toString()
    }

    override fun start(argsFile: Path, tempDir: Path): Process =
        ProcessBuilder(javaBinary(), "@" + argsFile.toAbsolutePath()).directory(tempDir.toFile()).start()
}

/**
 * Parent side of the process model (§4.4, A.5): validate, hash the input, write `job.json` and `child.args`,
 * start the child, wait (killing the process tree on `--timeout`), then use the child's result or run the
 * fallback over the spool.
 */
public class ChildJvmRunner(
    private val tempDirs: TempDirProvider? = null,
    private val tail: PipelineTail = OutputPipelineTail(),
    private val launcher: ChildLauncher = DefaultChildLauncher,
    private val log: LogSink = LogSink.NONE,
    private val classPath: String = System.getProperty("java.class.path"),
    /** The TTY progress line (§8.8); the CLI passes a [TtyProgressLine] on its stderr. */
    private val progress: ProgressSink = ProgressSink.NONE,
    private val clock: RunClock = RunClock(),
) {
    public fun run(options: RunOptions): RunResult {
        options.validate()
        val tmp = (tempDirs ?: PrivateTempDirProvider(options.tempDirBase)).create()
        val hook = Thread { TempCleanup.delete(tmp) }
        Runtime.getRuntime().addShutdownHook(hook)
        val redactor = TempPathRedactor(tmp)
        val start = clock.nanos()
        try {
            // Exit 2 means no outputs (§4.5), so the zip, input-kind and nested checks run here, before the child.
            val set = options.splitSet
            val checked = try {
                if (set != null) {
                    Ingest.check(set, options.limits, options.objectLimits, options.forceAnomalous)
                } else {
                    Ingest.check(options.input, options.limits, options.objectLimits, tmp.resolve(TempLayout.NESTED), options.forceAnomalous)
                }
            } catch (e: IngestException) {
                throw UsageException(e.code, e.message.orEmpty())
            }
            val pieceSha = set?.pieces.orEmpty().associate { it.fileName.toString() to sha256(it) }.toSortedMap()
            val inputSha = if (set != null) SplitSetInput.setSha256(pieceSha) else sha256(options.input)
            createOutDir(options.outDir)
            Files.createDirectories(tmp.resolve(TempLayout.JTMP))
            writeJob(options, inputSha, pieceSha, tmp)
            val argsFile = ChildArgs.write(tmp, options.childHeap, classPath)
            val process = launcher.start(argsFile, tmp)
            val stdout = pump(process.inputStream) { line ->
                val p = ProgressSink.parse(line)
                if (p != null) progress.progress(p.first, p.second, p.third) else if (!line.startsWith("PROGRESS ")) log.line(redactor.redact(line))
            }
            var sawOom = false
            val stderr = pump(process.errorStream) { line ->
                if (line.contains("java.lang.OutOfMemoryError")) sawOom = true
                log.line(redactor.redact(line))
            }
            val timedOut = !waitFor(process, options)
            stdout.join(PUMP_JOIN_MS)
            stderr.join(PUMP_JOIN_MS)
            val outcome = when {
                timedOut -> ChildOutcome.TIMED_OUT
                process.exitValue() == 0 && Files.isRegularFile(tmp.resolve(TempLayout.CHILD_RESULT)) -> ChildOutcome.OK
                process.exitValue() == OOM_EXIT || sawOom -> ChildOutcome.OOM
                else -> ChildOutcome.CRASHED
            }
            return if (outcome == ChildOutcome.OK) {
                val r = EngineJson.json.decodeFromString(ChildResult.serializer(), Files.readString(tmp.resolve(TempLayout.CHILD_RESULT)))
                RunResult(r.exitCode, r.exitReasons, outcome, r.warnings, r.resultLine, r.appId, r.versionName, r.versionCode, r.errorCode, r.errorPath, r.library)
            } else {
                ParentFallback(tail, log, clock).run(FallbackInput(options, inputSha, tmp, outcome, checked.kind, start, checked.anomalousInput, pieceSha))
            }
        } finally {
            if (TempCleanup.delete(tmp)) {
                try {
                    Runtime.getRuntime().removeShutdownHook(hook)
                } catch (_: IllegalStateException) {
                    // The JVM is already shutting down; the hook runs and finds nothing left.
                }
            }
        }
    }

    /** An output folder that cannot be created is `CBM-E010`, like any other output that cannot be written. */
    private fun createOutDir(dir: Path) {
        try {
            Files.createDirectories(dir)
        } catch (_: IOException) {
            throw OutputWriteException(dir.fileName?.toString() ?: "?")
        }
    }

    private fun sha256(f: Path): String = Files.newInputStream(f).use { Hashing.sha256Hex(it) }

    private fun slashes(p: Path): String = p.toAbsolutePath().toString().replace('\\', '/')

    private fun writeJob(o: RunOptions, sha: String, pieceSha: SortedMap<String, String>, tmp: Path) {
        val job = ScanJob(
            input = slashes(o.input),
            inputSha256 = sha,
            tempDir = tmp.toAbsolutePath().toString().replace('\\', '/'),
            outDir = o.outDir.toAbsolutePath().toString().replace('\\', '/'),
            asOf = o.asOf,
            effectiveOptions = (o.effectiveOptions + (OptionKeys.JOBS to o.jobs.toString())).toSortedMap(),
            limits = o.limits,
            budgets = o.budgets,
            objectLimits = o.objectLimits,
            nonDefaultOptions = o.nonDefaultOptions,
            gates = o.gates,
            toolInfo = o.toolInfo,
            thresholds = o.thresholds,
            timestamp = o.timestamp?.toString(),
            runDate = o.runDate,
            supplement = o.supplement,
            policyPath = o.policyPath?.toAbsolutePath()?.toString()?.replace('\\', '/'),
            pieces = o.splitSet?.pieces.orEmpty().map(::slashes),
            displayName = o.splitSet?.displayName,
            ignored = o.splitSet?.ignored.orEmpty(),
            pieceSha256 = pieceSha,
        )
        Files.writeString(tmp.resolve(TempLayout.JOB), EngineJson.json.encodeToString(ScanJob.serializer(), job), Charsets.UTF_8)
    }

    /** Waits for the child; on timeout kills it and its descendants in the A.5 order and returns false. */
    private fun waitFor(process: Process, o: RunOptions): Boolean {
        val t = o.timeout
        if (t == null || t.isZero) {
            process.waitFor()
            return true
        }
        if (process.waitFor(t.toMillis(), TimeUnit.MILLISECONDS)) return true
        ProcessTree.kill(process)
        return false
    }

    private fun pump(stream: InputStream, onLine: (String) -> Unit): Thread =
        Thread {
            stream.bufferedReader(Charsets.UTF_8).use { r: BufferedReader -> r.lineSequence().forEach(onLine) }
        }.apply {
            isDaemon = true
            start()
        }

    public companion object {
        /** HotSpot exit status after `-XX:+ExitOnOutOfMemoryError` (17, 21, 25; Windows and Linux; M0-04). */
        public const val OOM_EXIT: Int = 3
        private const val PUMP_JOIN_MS = 5_000L
    }
}

/** Builds `child.args` exactly as A.5: one argument per line, paths quoted with forward slashes. */
public object ChildArgs {
    public const val MAIN_CLASS: String = "dev.cbomatic.engine.child.ChildMain"

    public fun lines(tmp: Path, heap: String, classPath: String): List<String> = listOf(
        "-Xmx$heap",
        "-XX:+ExitOnOutOfMemoryError",
        "-XX:-HeapDumpOnOutOfMemoryError",
        "--enable-native-access=ALL-UNNAMED",
        "-XX:ErrorFile=${quote(tmp.resolve(TempLayout.HS_ERR).toString())}",
        "-Dfile.encoding=UTF-8",
        "-Dstdout.encoding=UTF-8",
        "-Dstderr.encoding=UTF-8",
        "-Duser.language=en",
        "-Duser.country=",
        "-Duser.timezone=UTC",
        "-Djava.io.tmpdir=${quote(tmp.resolve(TempLayout.JTMP).toString())}",
        "-cp",
        quote(classPath),
        MAIN_CLASS,
        quote(tmp.resolve(TempLayout.JOB).toString()),
    )

    public fun write(tmp: Path, heap: String, classPath: String): Path {
        val f = tmp.resolve(TempLayout.ARGS)
        Files.write(f, lines(tmp, heap, classPath), Charsets.UTF_8)
        return f
    }

    /** A backslash is an escape inside a quoted argument-file token, so paths use forward slashes. */
    public fun quote(s: String): String = "\"" + s.replace('\\', '/') + "\""
}

/** Kill order of A.5 / M0-04: list descendants first, then destroy, wait 5 s, force, then force the listed tree. */
public object ProcessTree {
    private const val GRACE_SECONDS = 5L

    public fun kill(process: Process) {
        val tree = process.descendants().toList()
        process.destroy()
        if (!process.waitFor(GRACE_SECONDS, TimeUnit.SECONDS)) {
            process.destroyForcibly()
            process.waitFor(GRACE_SECONDS, TimeUnit.SECONDS)
        }
        for (h in tree) {
            val live = h.descendants().toList()
            h.destroyForcibly()
            live.forEach { it.destroyForcibly() }
        }
    }
}

/** Deletes the scan temp folder with the antivirus retry rule; leftovers stay for the shutdown hook (§11.3). */
public object TempCleanup {
    public fun delete(dir: Path): Boolean {
        if (!Files.exists(dir)) return true
        val files = Files.walk(dir).use { s -> s.sorted(Comparator.reverseOrder()).toList() }
        var ok = true
        for (f in files) if (!FileRetry.attempt { Files.deleteIfExists(f) }) ok = false
        return ok
    }
}

/** What the fallback needs. */
public data class FallbackInput(
    val options: RunOptions,
    val inputSha256: String,
    val tempDir: Path,
    val outcome: ChildOutcome,
    /** From the parent's ingest check; null when unknown. */
    val inputKind: InputKind? = null,
    /** Run start (monotonic, `RunClock.nanos`) for the durations; null in tests. */
    val startNanos: Long? = null,
    /** `--force-anomalous` was needed (parent's ingest check), so the partial CBOM keeps `cbomatic:anomalousInput`. */
    val anomalousInput: Boolean = false,
    /** Split set: piece file name → SHA-256. */
    val pieceSha256: SortedMap<String, String> = sortedMapOf(),
)

/**
 * Parent fallback (§4.4, A.5 failure path): delete the tail's files in outDir, decode every spool file, one at a
 * time (findings above the cap are counted, not kept), turn each planned unit without a spool file into a diagnostic, write outputs with
 * scanComplete=false (and deterministic=false after a timeout kill). If this fails, write only
 * `internal/summary.json` with PARENT_FALLBACK_FAILED and exit 3.
 */
public class ParentFallback(private val tail: PipelineTail, private val log: LogSink, private val clock: RunClock = RunClock()) {
    public fun run(input: FallbackInput): RunResult {
        val out = input.options.outDir
        return try {
            runChecked(input)
        } catch (e: OutputWriteException) {
            log.line(CodeMeanings.line(OutputWriteException.CODE, e.relativePath))
            RunResult(ExitPolicy.INTERNAL, listOf(REASON_OUTPUT_LOCKED), input.outcome, emptyList(), errorCode = OutputWriteException.CODE, errorPath = e.relativePath)
        } catch (e: VirtualMachineError) {
            writeFailure(out)
        } catch (e: Exception) {
            writeFailure(out)
        }
    }

    private fun runChecked(input: FallbackInput): RunResult {
        val o = input.options
        tail.ownedFiles.forEach { Files.deleteIfExists(o.outDir.resolve(it)) }
        val reader = SpoolReader(input.tempDir.resolve(Spool.DIR))
        val planned = reader.units()
        val collector = ResultCollector(o.budgets.findingsPerScan, o.objectLimits.diagnosticsTotal)
        val done = mutableSetOf<Pair<String, String>>()
        reader.forEachRecord { rec ->
            done += rec.analyzerId to rec.unitKey
            collector.addResult(rec.result, FindingSource(rec.analyzerId, rec.unitKey))
            true
        }
        val status = when (input.outcome) {
            ChildOutcome.OOM -> DiagnosticStatus.OOM
            ChildOutcome.TIMED_OUT -> DiagnosticStatus.TIMED_OUT
            else -> DiagnosticStatus.CRASHED
        }
        val code = when (input.outcome) {
            ChildOutcome.OOM -> "CHILD-OOM"
            ChildOutcome.TIMED_OUT -> "CHILD-TIMEOUT"
            else -> "CHILD-CRASHED"
        }
        if (planned == null) {
            collector.addSignals(listOf(CoverageSignal("SCAN-ABORTED", "child stopped before planning units", CoverageLevel.MINIMAL, emptyList())))
        } else {
            planned.filter { (it.analyzerId to it.key) !in done }.forEach { u ->
                collector.addDiagnostics(listOf(AnalyzerDiagnostic(u.analyzerId, code, status, u.entries.map { e -> e.display }.sortedDistinct())))
            }
        }
        val coverage = ExitPolicy.coverage(collector, o.thresholds.coverage, scanAborted = false, anomalousInput = input.anomalousInput)
        val warnings = buildList {
            add(ExitPolicy.PARTIAL_WARNING)
            addAll(collector.warnings)
            addAll(CoverageNotes.w003(coverage))
            if (input.outcome == ChildOutcome.OOM) add(ExitPolicy.partial("the scan ran out of memory; ${ExitPolicy.OOM_HINT}"))
            if (input.outcome == ChildOutcome.TIMED_OUT) add(ExitPolicy.partial("the scan was stopped by --timeout"))
            if (reader.lockFailures > 0) add(FileRetry.warning(reader.lockFailures))
        }
        warnings.forEach { log.line(it) }
        val fallbackStart = clock.nanos()
        val result = tail.write(
            TailInput(
                fileName = o.displayName,
                inputSha256 = input.inputSha256,
                pieceSha256 = input.pieceSha256,
                inputKind = input.inputKind,
                asOf = o.asOf,
                toolInfo = o.toolInfo,
                results = collector,
                scanComplete = false,
                deterministic = input.outcome != ChildOutcome.TIMED_OUT,
                gates = o.gates,
                warnings = warnings,
                nonDefaultOptions = o.nonDefaultOptions,
                effectiveOptions = (o.effectiveOptions + (OptionKeys.JOBS to o.jobs.toString())).toSortedMap(),
                objectLimits = o.objectLimits,
                thresholds = o.thresholds,
                coverage = coverage,
                anomalousInput = input.anomalousInput,
                timestamp = o.timestamp,
                runDate = o.runDate,
                // The child's own split is lost; the parent reports the time until the fallback as analyzer time.
                timings = input.startNanos?.let { RunTimings(it, it, fallbackStart) },
                supplement = o.supplement,
                policyPath = o.policyPath,
            ),
            o.outDir,
        )
        return RunResult(result.exitCode, result.exitReasons, input.outcome, result.warnings, result.resultLine, result.appId, result.versionName, result.versionCode, library = result.library)
    }

    private fun writeFailure(out: Path): RunResult {
        val exit = RunExit(ExitPolicy.INTERNAL, listOf(ExitPolicy.REASON_PARENT_FALLBACK_FAILED))
        discardOutputs(out)
        try {
            Files.createDirectories(out.resolve("internal"))
            val summary = FailureSummary(exit = FailureExit(exit.code, exit.meaning.text, exit.reasons))
            Files.writeString(out.resolve(OutputPaths.SUMMARY), EngineJson.json.encodeToString(FailureSummary.serializer(), summary) + "\n")
        } catch (_: Exception) {
            log.line(CodeMeanings.line("CBM-E000", "internal/summary.json could not be written"))
        }
        return RunResult(exit.code, exit.reasons, ChildOutcome.CRASHED, emptyList())
    }

    /** Files the tail wrote before it failed state another exit code, and only `summary.json` may stay (§4.4). */
    private fun discardOutputs(out: Path) {
        for (path in tail.ownedFiles) {
            try {
                Files.deleteIfExists(out.resolve(path))
            } catch (_: IOException) {
                // Locked: the exit code and summary.json report the failure.
            }
        }
    }

    public companion object {
        /** Exit reason when an output file stayed locked (`CBM-E010`, exit 3). */
        public const val REASON_OUTPUT_LOCKED: String = "OUTPUT_NOT_WRITABLE"
    }
}

/** The only output after a failed fallback (§4.4): `{"schemaVersion":1,"exit":{"code":3,"meaning":"…","reasons":["PARENT_FALLBACK_FAILED"]}}`. */
@Serializable
public data class FailureSummary(val schemaVersion: Int = 1, val exit: FailureExit)

/** Exit part of [FailureSummary]. */
@Serializable
public data class FailureExit(val code: Int, val meaning: String, val reasons: List<String>)
