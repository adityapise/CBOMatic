package dev.cbomatic.engine.child

import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.CodeMeanings
import dev.cbomatic.api.CoverageNotes
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.engine.ingest.Ingest
import dev.cbomatic.engine.knowledge.KnowledgeLoader
import dev.cbomatic.engine.ingest.IngestCodes
import dev.cbomatic.engine.ingest.NestedOpener
import dev.cbomatic.engine.ingest.SplitSetInput
import dev.cbomatic.engine.ingest.TempFileUnavailableException
import dev.cbomatic.engine.ingest.ZipArtifactView
import dev.cbomatic.api.Analyzer
import dev.cbomatic.engine.runner.ChildResult
import dev.cbomatic.engine.runner.EngineJson
import dev.cbomatic.engine.runner.ExitPolicy
import dev.cbomatic.engine.runner.FileRetry
import dev.cbomatic.engine.runner.FindingSource
import dev.cbomatic.engine.runner.OptionKeys
import dev.cbomatic.engine.runner.OutputPipelineTail
import dev.cbomatic.engine.runner.OutputWriteException
import dev.cbomatic.engine.runner.ParentFallback
import dev.cbomatic.engine.runner.ResultCollector
import dev.cbomatic.engine.runner.RunClock
import dev.cbomatic.engine.runner.RunTimings
import dev.cbomatic.engine.runner.ScanJob
import dev.cbomatic.engine.runner.Spool
import dev.cbomatic.engine.runner.SpoolWriter
import dev.cbomatic.engine.runner.TailInput
import dev.cbomatic.engine.runner.TempLayout
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.time.Instant
import java.util.ServiceLoader
import kotlin.system.exitProcess

/**
 * Child JVM entry point (A.5): `ChildMain <tmp>/job.json`. Runs ingest (stub until P04a), analyzers with spooling,
 * and the pipeline tail ([OutputPipelineTail]: policy, exit decision, writers), then writes `child-result.json` and exits 0.
 * A [FatalUnitError] (non-OOM VirtualMachineError) ends the child with [UnitScheduler.CHILD_FATAL_EXIT].
 */
public object ChildMain {
    @JvmStatic
    public fun main(args: Array<String>) {
        val code = try {
            run(Path.of(args.single()))
        } catch (e: FatalUnitError) {
            ProtocolWriter.log("child: fatal VM error in an analyzer unit")
            UnitScheduler.CHILD_FATAL_EXIT
        }
        exitProcess(code)
    }

    /** Runs one job; returns the child exit code. */
    public fun run(jobFile: Path): Int {
        val clock = RunClock()
        val start = clock.nanos()
        val job = EngineJson.json.decodeFromString(ScanJob.serializer(), Files.readString(jobFile, Charsets.UTF_8))
        val tmp = Path.of(job.tempDir)
        val opts = job.effectiveOptions
        val settings = RunSettings(
            toolInfo = job.toolInfo,
            options = OptionKeys.analysisOptions(opts),
            limits = job.limits,
            budgets = job.budgets,
            objectLimits = job.objectLimits,
            thresholds = job.thresholds,
            asOf = job.asOf,
            jobs = opts[OptionKeys.JOBS]?.toIntOrNull()?.coerceAtLeast(1) ?: 1,
            knowledge = KnowledgeLoader.bundled(),
        )
        ProtocolWriter.progress("ingest", 0, 1)
        val opened = if (job.pieces.isEmpty()) {
            Ingest.open(Path.of(job.input), job.limits, job.objectLimits, tmp.resolve(TempLayout.NESTED), settings.options.forceAnomalous)
        } else {
            val set = SplitSetInput(job.pieces.map { Path.of(it) }, job.displayName.orEmpty(), job.ignored)
            Ingest.openSet(set, job.limits, job.objectLimits, settings.options.forceAnomalous)
        }
        opened.use { return runOpened(job, tmp, settings, opened, clock, start) }
    }

    private fun runOpened(job: ScanJob, tmp: Path, settings: RunSettings, opened: Ingest.Opened, clock: RunClock, start: Long): Int {
        val ingestDone = clock.nanos()
        val ingest = opened.result
        val fileName = job.displayName ?: Path.of(job.input).fileName.toString()
        val spool = SpoolWriter(tmp.resolve(Spool.DIR), job.budgets.spoolBytesTotal)
        val scheduler = UnitScheduler(settings, spool) { ProtocolWriter.log(it) }
        val collector = ResultCollector(job.budgets.findingsPerScan, job.objectLimits.diagnosticsTotal)
        collector.addSignals(ingest.signals)
        collector.addDiagnostics(ingest.diagnostics)
        ingest.janus?.let { collector.addFindings(listOf(it), FindingSource(INGEST, "")) }
        val stage = if (ingest.kind == null) {
            spool.writeUnits(emptyList())
            collector.addDiagnostics(listOf(AnalyzerDiagnostic(INGEST, IngestCodes.LIMIT_ENTRIES, DiagnosticStatus.BUDGET_EXCEEDED, emptyList())))
            ProtocolWriter.progress("ingest", 1, 1)
            StageResult(emptyList(), emptyList(), emptyList(), allUnitsRan = true)
        } else {
            val view = ZipArtifactView(ingest.kind, fileName, job.inputSha256, opened.containers, ingest.skippedEntries,
                NestedOpener(job.limits, job.objectLimits, tmp.resolve(TempLayout.NESTED)))
            val analyzers = ServiceLoader.load(Analyzer::class.java).toList().filter { it.accepts(view) }.sortedBy { it.id }
            val phases = scheduler.phases(analyzers)
            val planned = scheduler.plan(analyzers, view)
            spool.writeUnits(planned.map { it.unit })
            ProtocolWriter.progress("ingest", 1, 1)
            scheduler.run(phases, planned, view)
        }
        stage.results.forEachIndexed { i, r -> collector.addResult(r, stage.units[i].let { FindingSource(it.analyzerId, it.key) }) }
        collector.addDiagnostics(stage.extraDiagnostics)
        ProtocolWriter.log("inflated bytes: ${opened.archive.totalInflated}")
        // cbomatic:scanComplete is false whenever any unit did not finish cleanly (A.6 "partial").
        val partial = ExitPolicy.isPartial(stage.allUnitsRan, collector.diagnostics)
        val scanComplete = !partial
        // No unit can run when ingest stopped at the entry-count limit (A.15 SCAN-ABORTED).
        val coverage = ExitPolicy.coverage(collector, job.thresholds.coverage, scanAborted = ingest.kind == null, anomalousInput = ingest.anomalousInput)
        val analyzersDone = clock.nanos()
        val warnings = buildList {
            if (partial) add(ExitPolicy.partialWarning(collector.diagnostics))
            addAll(ingest.warnings)
            addAll(collector.warnings)
            addAll(CoverageNotes.w003(coverage))
            if (collector.diagnostics.any { it.code == TempFileUnavailableException.CODE }) add(CodeMeanings.line(TempFileUnavailableException.CODE))
            if (spool.failedWrites > 0) add(FileRetry.warning(spool.failedWrites))
        }
        val out = Path.of(job.outDir)
        ProtocolWriter.progress("write", 0, 1)
        val childResult = try {
            val tail = OutputPipelineTail(clock).write(
                TailInput(
                    fileName = fileName, inputSha256 = job.inputSha256, inputKind = ingest.kind, asOf = job.asOf, toolInfo = job.toolInfo,
                    results = collector, scanComplete = scanComplete, deterministic = true, gates = job.gates, warnings = warnings,
                    nonDefaultOptions = job.nonDefaultOptions, effectiveOptions = job.effectiveOptions, objectLimits = job.objectLimits,
                    thresholds = job.thresholds, coverage = coverage, anomalousInput = ingest.anomalousInput,
                    timestamp = job.timestamp?.let { Instant.parse(it) }, runDate = job.runDate,
                    timings = RunTimings(start, ingestDone, analyzersDone),
                    supplement = job.supplement, policyPath = job.policyPath?.let { Path.of(it) }, pieceSha256 = job.pieceSha256,
                ),
                out,
            )
            ChildResult(tail.exitCode, tail.exitReasons, tail.scanComplete, tail.resultLine, tail.warnings, tail.appId, tail.versionName, tail.versionCode, library = tail.library)
        } catch (e: OutputWriteException) {
            // §8.1: an output stayed locked after the retries -> CBM-E010, exit 3; the parent reports it.
            ChildResult(ExitPolicy.INTERNAL, listOf(ParentFallback.REASON_OUTPUT_LOCKED), scanComplete, errorCode = OutputWriteException.CODE, errorPath = e.relativePath)
        }
        ProtocolWriter.progress("write", 1, 1)
        ProtocolWriter.log(HeapPeak.line())
        val result = tmp.resolve(TempLayout.CHILD_RESULT)
        val part = tmp.resolve(TempLayout.CHILD_RESULT + ".part")
        Files.writeString(part, EngineJson.json.encodeToString(ChildResult.serializer(), childResult), Charsets.UTF_8)
        Files.move(part, result, StandardCopyOption.ATOMIC_MOVE)
        ProtocolWriter.result(TempLayout.CHILD_RESULT)
        return 0
    }

    /** Analyzer id of what ingest itself reports. */
    private const val INGEST = "ingest"
}
