package dev.cbomatic.cli

import java.io.Console
import kotlin.system.exitProcess

/**
 * Entry point (`dev.cbomatic.cli.MainKt`, A.17 launchers). The only shipped code that writes to the process's stdout
 * and stderr (§11.4, A.13 rule 6): stdout gets the single result line, stderr everything else. Lines end with `\n`
 * written here, never the platform separator (§8.10).
 */
public fun main(args: Array<String>) {
    val console = CliConsole(
        writeOut = { text ->
            System.out.print(text)
            System.out.flush()
        },
        writeErr = { text ->
            System.err.print(text)
            System.err.flush()
        },
        stderrIsTerminal = interactive(System.console()),
    )
    exitProcess(Cli(console).run(args))
}

/**
 * Whether the process talks to a terminal (the TTY-only progress line, §8.8). JDK 17-21 return a console only when
 * stdin and stdout are both terminals; JDK 22+ always return one and answer with `isTerminal()` (called by name,
 * since the build targets 17). Stderr itself cannot be queried from Java, so a terminal session counts.
 */
private fun interactive(console: Console?): Boolean {
    if (console == null) return false
    val isTerminal = console.javaClass.methods.firstOrNull { it.name == "isTerminal" && it.parameterCount == 0 } ?: return true
    return isTerminal.invoke(console) as? Boolean ?: false
}
