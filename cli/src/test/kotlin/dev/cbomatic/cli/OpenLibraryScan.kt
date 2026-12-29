package dev.cbomatic.cli

import dev.cbomatic.engine.child.ChildMain
import dev.cbomatic.engine.ingest.InputKindDetector
import dev.cbomatic.engine.runner.ChildArgs
import dev.cbomatic.engine.runner.ChildLauncher
import dev.cbomatic.engine.runner.DefaultChildLauncher
import java.nio.file.Files

/**
 * Starts the child JVM with AAR and JAR scanning switched on, which v0.1.2 ships off (REL12). The switch is code only, so
 * a test main class from the test class path opens it and then runs the real child.
 */
val OpenLibraryScan: ChildLauncher = ChildLauncher { argsFile, tempDir ->
    val lines = Files.readAllLines(argsFile)
    check(ChildArgs.MAIN_CLASS in lines)
    Files.write(argsFile, lines.map { if (it == ChildArgs.MAIN_CLASS) OpenLibraryChildMain::class.java.name else it })
    DefaultChildLauncher.start(argsFile, tempDir)
}

/** The parent checks the input before it starts the child, so a test opens the switch in both JVMs. */
fun <T> withLibraryScan(on: Boolean, block: () -> T): T {
    val before = InputKindDetector.scanLibraries
    InputKindDetector.scanLibraries = on
    try {
        return block()
    } finally {
        InputKindDetector.scanLibraries = before
    }
}

object OpenLibraryChildMain {
    @JvmStatic
    fun main(args: Array<String>) {
        InputKindDetector.scanLibraries = true
        ChildMain.main(args)
    }
}
