package dev.cbomatic.cli

import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir

/**
 * End-to-end through the installed launcher (`:cli:installDist`, A.17): the §8.1 layout, `_2` on a second run, exactly
 * one stdout line ending in `READ-ME-FIRST.txt`, logs on stderr, an orphaned supplement entry (CBM-W006) and the
 * keystore-password note on the Kotlin zoo app (kt036, P16b open point).
 */
class EndToEndSmokeTest {
    @TempDir
    lateinit var dir: Path

    private fun launch(vararg args: String): InstalledCli.Run = InstalledCli(dir).run(*args)

    private fun assertOneResultLine(run: InstalledCli.Run, readMe: String) = InstalledCli.assertResultLine(run.resultLine(), run.code, readMe)

    @Test
    fun `default layout, second run gets _2, one stdout line, logs on stderr`() {
        val apk = Files.copy(CliFx.smallApk, dir.resolve("app.apk"))
        val first = launch("scan", apk.fileName.toString(), "--fail-on-coverage", "none")
        assertEquals(0, first.code, first.stderr)
        val root = dir.resolve("cbomatic-out")
        val folders = Files.list(root).use { s -> s.map { it.fileName.toString() }.sorted().toList() }
        assertEquals(1, folders.size, folders.toString())
        val name = folders.single()
        assertTrue(name.matches(Regex("dev\\.droidcbom\\.zoo\\.java_\\d+_\\d{8}")), name)
        assertOneResultLine(first, "cbomatic-out/$name/READ-ME-FIRST.txt")
        assertTrue(first.stderr.contains("scanning app.apk"), first.stderr)
        // stderr is a pipe here, not a terminal: no progress line (P19a open point).
        assertTrue(!first.stderr.contains('\r') && !first.stderr.contains("Analysing"), first.stderr)
        val out = root.resolve(name)
        for (f in listOf(
            "READ-ME-FIRST.txt", "submission/cbom.cdx.json", "submission/certin-product.csv", "submission/certin-algorithms.csv",
            "submission/certin-keys.csv", "submission/certin-protocols.csv", "submission/certin-certificates.csv", "submission/sbi-appendix-t.csv",
            "submission/submission.html", "internal/report.html", "internal/report.md", "internal/findings.csv", "internal/summary.json", "internal/scan.log",
        )) {
            assertTrue(Files.isRegularFile(out.resolve(f)), "missing $f")
        }
        val leftovers = Files.walk(root).use { s -> s.filter { it.fileName.toString().endsWith(".part") || it.fileName.toString().startsWith(".cbomatic-run") }.toList() }
        assertEquals(emptyList(), leftovers)

        val second = launch("scan", apk.fileName.toString(), "--fail-on-coverage", "none")
        assertEquals(0, second.code, second.stderr)
        assertOneResultLine(second, "cbomatic-out/${name}_2/READ-ME-FIRST.txt")
        assertTrue(Files.isRegularFile(root.resolve("${name}_2").resolve("READ-ME-FIRST.txt")))
    }

    @Test
    fun `orphaned supplement entry and the keystore-password note on the Kotlin zoo app`() {
        val apk = Files.copy(CliFx.kotlinApk, dir.resolve("zoo.apk"))
        Files.writeString(dir.resolve("s.yaml"), "schemaVersion: 1\nproduct:\n  supplier: \"Zoo Supplier\"\nassets:\n  - bomRef: \"keydef:no-such-key:0000000000000000\"\n    state: active\n")
        val run = launch("scan", apk.fileName.toString(), "-o", "out", "--supplement", "s.yaml", "--reproducible", "--as-of", "2027-04-16", "--fail-on-coverage", "none", "-v")
        assertTrue(run.code in setOf(0, 1), "exit ${run.code}: ${run.stderr}")
        assertOneResultLine(run, "out/READ-ME-FIRST.txt")
        assertTrue(run.stderr.contains("CBM-W006"), run.stderr)
        val out = dir.resolve("out")
        val readMe = Files.readString(out.resolve("READ-ME-FIRST.txt"))
        assertTrue(readMe.contains("ORPHANED SUPPLEMENT ENTRIES (1)") && readMe.contains("keydef:no-such-key:0000000000000000"), readMe)
        val summary = Files.readString(out.resolve("internal").resolve("summary.json"))
        assertTrue(summary.contains("CBM-W006"), summary)
        assertTrue(Regex("\"supplementSha256\":\\s*\"[0-9a-f]{64}\"").containsMatchIn(summary), summary)
        assertTrue(Files.readString(out.resolve("submission").resolve("cbom.cdx.json")).contains("Zoo Supplier"))
        assertTrue(Files.readString(out.resolve("internal").resolve("findings.csv")).contains("FIND-KEYSTORE-CONST-PW"), "kt036 must raise FIND-KEYSTORE-CONST-PW")
    }
}
