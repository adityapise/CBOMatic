package dev.cbomatic.cli

import java.nio.file.Files
import java.nio.file.Path
import java.util.SortedMap

/**
 * The files of one output folder by relative path (`/`-separated, sorted), without `internal/scan.log`, the only file
 * that may differ between two `--reproducible` runs (§8.10).
 */
class OutputTree private constructor(val files: SortedMap<String, ByteArray>) {
    /**
     * Byte compare; null when equal. Otherwise names the first differing file, shows its unified diff (at most
     * [UnifiedDiff.MAX_LINES] lines) and lists the other differing files. `this` is the expected side.
     */
    fun difference(actual: OutputTree): String? {
        val names = (files.keys + actual.files.keys).toSortedSet().filterNot { files[it].contentEquals(actual.files[it]) }
        val first = names.firstOrNull() ?: return null
        val expectedBytes = files[first]
        val actualBytes = actual.files[first]
        return buildString {
            append("first differing file: ").append(first)
            when {
                expectedBytes == null -> append(" (not expected, but written)")
                actualBytes == null -> append(" (expected, but not written)")
            }
            append('\n')
            append(UnifiedDiff.of(first, text(expectedBytes), text(actualBytes)))
            if (names.size > 1) append("other differing files: ").append(names.drop(1).joinToString(", ")).append('\n')
        }
    }

    companion object {
        /** The §8.1 layout without `scan.log`. */
        val FILES: List<String> = listOf(
            "READ-ME-FIRST.txt", "internal/findings.csv", "internal/report.html", "internal/report.md", "internal/summary.json",
            "submission/cbom.cdx.json", "submission/certin-algorithms.csv", "submission/certin-certificates.csv",
            "submission/certin-keys.csv", "submission/certin-product.csv", "submission/certin-protocols.csv",
            "submission/sbi-appendix-t.csv", "submission/submission.html",
        )

        fun of(files: Map<String, ByteArray>): OutputTree = OutputTree(files.toSortedMap())

        fun read(dir: Path): OutputTree {
            val paths = Files.walk(dir).use { s -> s.filter { Files.isRegularFile(it) }.toList() }
            return of(paths.associate { dir.relativize(it).joinToString("/") to Files.readAllBytes(it) } - OutputFolder.SCAN_LOG)
        }

        private fun text(bytes: ByteArray?): String = bytes?.toString(Charsets.UTF_8).orEmpty()
    }
}

/** A small line diff in unified format for test failure messages (no diff library in Appendix B). */
object UnifiedDiff {
    /** A.18: at most this many lines, the cut note included. */
    const val MAX_LINES: Int = 200
    private const val CONTEXT = 3

    /** Above this edit distance the changed region is shown as one replaced block (it is cut at [MAX_LINES] anyway). */
    private const val MAX_EDITS = 2000

    private data class Op(val sign: Char, val line: String)

    fun of(name: String, expected: String, actual: String): String {
        val body = hunks(edits(lines(expected), lines(actual)))
        val all = listOf("--- expected/$name", "+++ actual/$name") + body
        val shown = if (all.size <= MAX_LINES) all else all.take(MAX_LINES - 1) + "... ${all.size - MAX_LINES + 1} more diff lines"
        return shown.joinToString("\n", postfix = "\n") { visible(it) }
    }

    private fun lines(text: String): List<String> = if (text.isEmpty()) emptyList() else text.split('\n')

    /** CR and BOM differences must be readable in a console. */
    private fun visible(line: String): String = line.replace("\r", "\\r").replace("\uFEFF", "\\uFEFF")

    private fun edits(a: List<String>, b: List<String>): List<Op> {
        val shorter = minOf(a.size, b.size)
        var head = 0
        while (head < shorter && a[head] == b[head]) head++
        var tail = 0
        while (tail < shorter - head && a[a.size - 1 - tail] == b[b.size - 1 - tail]) tail++
        val midA = a.subList(head, a.size - tail)
        val midB = b.subList(head, b.size - tail)
        val middle = myers(midA, midB) ?: (midA.map { Op('-', it) } + midB.map { Op('+', it) })
        return a.take(head).map { Op(' ', it) } + middle + a.takeLast(tail).map { Op(' ', it) }
    }

    /** Myers' greedy O(ND) shortest edit script; null above [MAX_EDITS]. `trace[d][k + d]` = furthest x on diagonal k. */
    private fun myers(a: List<String>, b: List<String>): List<Op>? {
        val trace = mutableListOf<IntArray>()
        for (d in 0..minOf(a.size + b.size, MAX_EDITS)) {
            val row = IntArray(2 * d + 1)
            trace += row
            for (k in -d..d step 2) {
                var x = when {
                    d == 0 -> 0
                    goesDown(trace[d - 1], d, k) -> trace[d - 1][k + d]
                    else -> trace[d - 1][k + d - 2] + 1
                }
                while (x < a.size && x - k < b.size && a[x] == b[x - k]) x++
                row[k + d] = x
                if (x >= a.size && x - k >= b.size) return backtrack(a, b, trace)
            }
        }
        return null
    }

    /** Whether step [d] reaches diagonal [k] by an insertion (from k + 1) rather than a deletion (from k - 1). */
    private fun goesDown(previous: IntArray, d: Int, k: Int): Boolean =
        k == -d || (k != d && previous[k + d - 2] < previous[k + d])

    private fun backtrack(a: List<String>, b: List<String>, trace: List<IntArray>): List<Op> {
        val ops = ArrayDeque<Op>()
        var x = a.size
        var y = b.size
        for (d in trace.lastIndex downTo 1) {
            val k = x - y
            val down = goesDown(trace[d - 1], d, k)
            val fromX = if (down) trace[d - 1][k + d] else trace[d - 1][k + d - 2]
            val fromY = fromX - if (down) k + 1 else k - 1
            // The step is one edit followed by equal lines; walk it backwards.
            val afterEdit = if (down) fromX else fromX + 1
            while (x > afterEdit) ops.addFirst(Op(' ', a[--x]))
            ops.addFirst(if (down) Op('+', b[fromY]) else Op('-', a[fromX]))
            x = fromX
            y = fromY
        }
        while (x > 0) ops.addFirst(Op(' ', a[--x]))
        return ops
    }

    private fun hunks(ops: List<Op>): List<String> {
        val out = mutableListOf<String>()
        val changed = ops.indices.filter { ops[it].sign != ' ' }
        var i = 0
        var consumed = 0
        var lineA = 1
        var lineB = 1
        while (i < changed.size) {
            var last = i
            while (last + 1 < changed.size && changed[last + 1] - changed[last] <= 2 * CONTEXT) last++
            val from = maxOf(0, changed[i] - CONTEXT)
            val to = minOf(ops.size, changed[last] + CONTEXT + 1)
            // Everything between two hunks is unchanged, so both sides advance equally.
            lineA += from - consumed
            lineB += from - consumed
            val hunk = ops.subList(from, to)
            val countA = hunk.count { it.sign != '+' }
            val countB = hunk.count { it.sign != '-' }
            out += "@@ -${if (countA == 0) 0 else lineA},$countA +${if (countB == 0) 0 else lineB},$countB @@"
            hunk.mapTo(out) { "${it.sign}${it.line}" }
            lineA += countA
            lineB += countB
            consumed = to
            i = last + 1
        }
        return out
    }
}
