package dev.cbomatic.tools.corpus

import java.nio.file.Files
import java.nio.file.Path
import org.junit.jupiter.api.io.TempDir
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PerformanceSectionTest {
    @TempDir
    lateinit var repo: Path

    private val sha = "ab".repeat(32)

    private fun result(name: String, body: String) {
        val dir = Files.createDirectories(repo.resolve("bench").resolve("results"))
        Files.writeString(dir.resolve(name), "# bench\n\n<!-- nfr4-summary -->\n$body\n<!-- /nfr4-summary -->\n\n## Machine\n")
    }

    @Test
    fun `without a reference run the timings are pending and the lock is listed`() {
        Files.createDirectories(repo.resolve("bench"))
        Files.writeString(repo.resolve("bench").resolve("reference.lock"), "# c\n$sha  12  bench/synth-150m.apk\n")
        result("2026-12-23-smoke.md", "| smoke row |")
        val s = CorpusReport.performance(repo)
        assertContains(s, "| bench/synth-150m.apk | 12 | $sha |")
        assertContains(s, "PENDING: timings of the reference inputs")
        assertFalse("smoke row" in s, s)
    }

    @Test
    fun `the newest dated result gives the summary block`() {
        result("2027-01-02.md", "| old |")
        result("2027-01-03.md", "| newer |")
        result("2027-01-03-2.md", "| newest |")
        val s = CorpusReport.performance(repo)
        assertContains(s, "From `bench/results/2027-01-03-2.md`:\n\n| newest |\n")
        assertFalse("PENDING: timings" in s)
        assertTrue("old" !in s && "newer" !in s)
        assertContains(s, "PENDING: no `bench/reference.lock`.")
    }
}
