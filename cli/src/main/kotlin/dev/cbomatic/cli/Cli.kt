package dev.cbomatic.cli

import com.github.ajalt.clikt.core.CliktCommand
import com.github.ajalt.clikt.core.CliktError
import com.github.ajalt.clikt.core.Context
import com.github.ajalt.clikt.core.PrintCompletionMessage
import com.github.ajalt.clikt.core.PrintHelpMessage
import com.github.ajalt.clikt.core.PrintMessage
import com.github.ajalt.clikt.core.ProgramResult
import com.github.ajalt.clikt.core.context
import com.github.ajalt.clikt.core.parse
import com.github.ajalt.clikt.core.subcommands
import com.github.ajalt.clikt.core.terminal
import com.github.ajalt.mordant.terminal.Terminal
import dev.cbomatic.api.CbomaticInternalException
import dev.cbomatic.engine.ingest.JanusCheck
import dev.cbomatic.engine.runner.OutputWriteException
import dev.cbomatic.engine.runner.RunClock
import dev.cbomatic.engine.runner.UsageException
import java.nio.file.Path

/** `cbomatic` without a subcommand: help only. */
public class RootCommand : CliktCommand(name = "cbomatic") {
    init {
        context { terminal = Terminal(width = HELP_WIDTH) }
    }

    override fun help(context: Context): String = "Offline crypto inventory (CBOM) for Android apps. --version or -V: same as the version command."

    override fun run(): Unit = Unit

    private companion object {
        const val HELP_WIDTH = 100
    }
}

/**
 * The `cbomatic` command line (§9.1, A.6). Clikt wiring per A.6: never `main()` (its usage errors exit 1); `parse`
 * and map: help/message → print, exit 0; usage errors → `CBM-E012`, exit 2; `ProgramResult` → its code; a
 * [UsageException] → its `CBM-E` code (exit 2); `CBM-E010` → exit 3; anything else → `CBM-E000`, exit 3.
 */
public class Cli(
    private val console: CliConsole,
    private val clock: RunClock = RunClock(),
    private val cwd: Path = Path.of(""),
    private val env: (String) -> String? = { System.getenv(it) },
    private val executor: ScanExecutor = DefaultScanExecutor(console, clock, cwd),
) {
    public fun run(args: Array<String>): Int {
        val root = command()
        return try {
            root.parse(versionAlias(args))
            0
        } catch (e: ProgramResult) {
            e.statusCode
        } catch (e: PrintHelpMessage) {
            help(root, e)
        } catch (e: PrintCompletionMessage) {
            help(root, e)
        } catch (e: PrintMessage) {
            help(root, e)
        } catch (e: CliktError) {
            fail(ErrorCatalogue.E012, usageText(root, e))
        } catch (e: UsageException) {
            fail(e.code, e.message.orEmpty().removePrefix("${e.code}: "))
        } catch (e: OutputWriteException) {
            fail(ErrorCatalogue.E010, e.relativePath)
        } catch (e: CbomaticInternalException) {
            fail(ErrorCatalogue.E000, null)
        } catch (e: Exception) {
            fail(ErrorCatalogue.E000, null)
        }
    }

    /** The command tree (A.6): scan, validate, policy list/show, version, the init-supplement stub. */
    public fun command(): RootCommand = RootCommand().subcommands(
        ScanCommand(ScanPlanner(clock, cwd, env), executor),
        ValidateCommand(console, cwd),
        PolicyCommand().subcommands(PolicyListCommand(console, cwd), PolicyShowCommand(console, cwd)),
        VersionCommand(console),
        InitSupplementCommand(console),
    )

    private fun help(root: RootCommand, e: CliktError): Int {
        root.getFormattedHelp(e)?.let { text -> text.trimEnd().lines().forEach { console.out(it) } }
        return 0
    }

    private fun fail(code: String, detail: String?): Int {
        console.err(ErrorCatalogue.message(code, ingestDetail(code, detail)))
        return ErrorCatalogue.exit(code)
    }

    /**
     * Ingest errors arrive as "CBM-E005 ZIP-DUPLICATE: Android would refuse this file": keep only the A.19 check name (and
     * the Janus rule). An `INPUT-…` name says nothing that the meaning of the code does not say. A refused library gets the
     * plain reason, with the check name only where the reason alone does not say which check it was.
     */
    private fun ingestDetail(code: String, detail: String?): String? {
        if (detail == null || !detail.startsWith("$code ")) return detail
        val check = detail.removePrefix("$code ").substringBefore(':')
        if (check.startsWith("INPUT-")) return null
        if (code == ErrorCatalogue.E002) {
            val name = check.substringBefore(' ')
            val reason = detail.substringAfter(": ")
            return if (name.endsWith("NO-CLASSES") || name.endsWith("NO-CLASSES-JAR")) reason else "$reason ($name)"
        }
        return if (JanusCheck.RULE in detail) "$check, ${JanusCheck.RULE}" else check
    }

    /** Clikt's usage message without its `Error: ` prefix (A.6). */
    private fun usageText(root: RootCommand, e: CliktError): String {
        val text = root.getFormattedHelp(e).orEmpty()
        val line = text.lines().lastOrNull { it.startsWith(ERROR_PREFIX) }?.removePrefix(ERROR_PREFIX)
        return (line ?: e.message ?: "invalid option").trim()
    }

    /** `cbomatic --version` and `cbomatic -V` are `cbomatic version` (FIX05); only as the first argument, so `scan -V` stays an error. */
    private fun versionAlias(args: Array<String>): Array<String> =
        if (args.isNotEmpty() && args[0] in VERSION_FLAGS) arrayOf(VERSION) + args.drop(1) else args

    private companion object {
        const val ERROR_PREFIX = "Error: "
        const val VERSION = "version"
        val VERSION_FLAGS = setOf("--version", "-V")
    }
}
