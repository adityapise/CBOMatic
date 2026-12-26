package dev.cbomatic.engine.child

/**
 * The child's only console writer (A.5): stdout carries protocol lines `PROGRESS <phase> <n> <m>` and
 * `RESULT <path>`; stderr carries log lines, which the parent forwards to its log.
 */
public object ProtocolWriter {
    @Synchronized
    public fun progress(phase: String, n: Int, m: Int) {
        System.out.println("PROGRESS $phase $n $m")
        System.out.flush()
    }

    @Synchronized
    public fun result(path: String) {
        System.out.println("RESULT $path")
        System.out.flush()
    }

    @Synchronized
    public fun log(line: String) {
        System.err.println(line)
        System.err.flush()
    }
}
