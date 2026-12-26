package dev.cbomatic.cli

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.util.concurrent.TimeUnit
import kotlin.io.path.name
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource

/**
 * A.17 step 4, §12: `SHA256SUMS.txt`, written by `sha256sum` as in release.yml, can be checked with `sha256sum -c` and
 * with `Get-FileHash` in both PowerShells, and both notice a changed zip. A shell that this machine lacks is skipped.
 */
@Tag("distribution")
class ChecksumFileTest {
    @TempDir
    lateinit var dir: Path

    @ParameterizedTest
    @ValueSource(strings = ["sha256sum", "pwsh", "powershell"])
    fun `the checksum file accepts the zips and rejects a changed one`(tool: String) {
        val sha256sum = onPath("sha256sum")
        val program = onPath(tool)
        assumeTrue(sha256sum != null && program != null, "$tool or sha256sum is not installed")
        val names = listOf(ReleaseZip.jvm, ReleaseZip.os).map { zip -> Files.copy(zip, dir.resolve(zip.name)).name }.sorted()
        // -t: "<hex>  <file>" also on Windows, where sha256sum otherwise marks files as binary; on Linux it is the default.
        val (written, sums) = run(listOf(sha256sum.toString(), "-t") + names)
        assertEquals(0, written)
        assertTrue(sums.matches(Regex("([0-9a-f]{64}  cbomatic-[^\\s]+\\.zip\n){2}")), sums)
        Files.writeString(dir.resolve("SHA256SUMS.txt"), sums)

        val check = if (tool == "sha256sum") listOf(program.toString(), "-c", "SHA256SUMS.txt") else listOf(program.toString(), "-NoProfile", "-NonInteractive", "-Command", POWERSHELL)
        val (good, output) = run(check)
        assertEquals(0, good, output)
        assertEquals(names.map { "$it: OK" }, output.lines().map { it.trim() }.filter { it.isNotEmpty() })

        Files.write(dir.resolve(names.first()), byteArrayOf(0))
        val (_, changed) = run(check)
        assertEquals(1, names.count { "$it: OK" in changed }, changed)
        assertTrue("${names.first()}: FAILED" in changed, changed)
    }

    private fun run(command: List<String>): Pair<Int, String> {
        val output = dir.resolve("output.txt")
        val builder = ProcessBuilder(command).directory(dir.toFile()).redirectErrorStream(true).redirectOutput(output.toFile())
        // Set by a pwsh that started Gradle, it hides Windows PowerShell's own modules; a user's own window has the right one.
        builder.environment().keys.removeAll { it.equals("PSModulePath", ignoreCase = true) }
        val process = builder.start()
        assertTrue(process.waitFor(2, TimeUnit.MINUTES), "${command.first()} did not finish")
        return process.exitValue() to Files.readString(output)
    }

    private fun onPath(program: String): Path? = System.getenv("PATH").split(System.getProperty("path.separator")).filter { it.isNotBlank() }
        .flatMap { folder -> listOf("$program.exe", program).map { Paths.get(folder.trim('"')).resolve(it) } }.firstOrNull { Files.isRegularFile(it) }

    private companion object {
        /** The same check of all zips as in release.yml. The README checks only the zip a user has downloaded (ReadmeExamplesTest). */
        val POWERSHELL = """
            Get-Content SHA256SUMS.txt | ForEach-Object {
              ${'$'}hash, ${'$'}file = ${'$'}_ -split '  ', 2
              if ((Get-FileHash -Algorithm SHA256 ${'$'}file).Hash -eq ${'$'}hash) { ${'$'}file + ': OK' } else { ${'$'}file + ': FAILED' }
            }
        """.trimIndent()
    }
}
