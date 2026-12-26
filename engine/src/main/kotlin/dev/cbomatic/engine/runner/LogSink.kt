package dev.cbomatic.engine.runner

import java.nio.file.Path

/** Receives log lines; the CLI connects it to stderr and `internal/scan.log` (§11.4). */
public fun interface LogSink {
    public fun line(text: String)

    public companion object {
        public val NONE: LogSink = LogSink { }
    }
}

/** Rewrites every spelling of the temp folder path to `<tmp>` (§11.4). */
public class TempPathRedactor(tempDir: Path) {
    private val forms: List<String> = run {
        val abs = tempDir.toAbsolutePath().normalize().toString()
        listOf(abs, abs.replace('\\', '/'), abs.replace('\\', '/').replace("/", "\\\\")).distinct().sortedByDescending { it.length }
    }

    public fun redact(text: String): String = forms.fold(text) { acc, f -> acc.replace(f, "<tmp>", ignoreCase = true) }
}
