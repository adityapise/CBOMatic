package dev.cbomatic.engine.runner

/** Receives the child's `PROGRESS <phase> <n> <m>` lines (A.5). */
public fun interface ProgressSink {
    public fun progress(phase: String, n: Int, m: Int)

    public companion object {
        public val NONE: ProgressSink = ProgressSink { _, _, _ -> }

        /** Parses one protocol line; null when it is not a well-formed `PROGRESS` line. */
        public fun parse(line: String): Triple<String, Int, Int>? {
            val p = line.split(' ')
            if (p.size != PARTS || p[0] != PREFIX) return null
            val n = p[2].toIntOrNull() ?: return null
            val m = p[3].toIntOrNull() ?: return null
            return Triple(p[1], n, m)
        }

        private const val PARTS = 4
        private const val PREFIX = "PROGRESS"
    }
}

/**
 * The TTY-only progress line on stderr (§8.8 "Progress"): one phase line, redrawn in place with `\r`, cleared by
 * [finish]. When stderr is not a terminal ([isTty] false) nothing is written, so redirected logs and `scan.log` stay
 * clean. [write] is the CLI's stderr writer (only `cli.Main` prints, §11.4).
 */
public class TtyProgressLine(private val isTty: Boolean, private val write: (String) -> Unit) : ProgressSink {
    private var width = 0

    override fun progress(phase: String, n: Int, m: Int) {
        if (!isTty) return
        val text = text(phase, n, m) ?: return
        val pad = maxOf(width - text.length, 0)
        width = text.length
        write("\r" + text + " ".repeat(pad))
    }

    /** Clears the line before the result line is printed. */
    public fun finish() {
        if (!isTty || width == 0) return
        write("\r" + " ".repeat(width) + "\r")
        width = 0
    }

    public companion object {
        /** Fixed phase texts; null for phases that are not shown. */
        public fun text(phase: String, n: Int, m: Int): String? = when (phase) {
            "ingest" -> "Reading the input…"
            "analyze" -> "Analysing $n/$m units…"
            "write" -> "Writing outputs…"
            else -> null
        }
    }
}
