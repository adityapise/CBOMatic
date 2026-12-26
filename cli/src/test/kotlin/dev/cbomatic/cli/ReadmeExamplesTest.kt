package dev.cbomatic.cli

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.util.concurrent.TimeUnit
import kotlin.io.path.name
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.condition.EnabledOnOs
import org.junit.jupiter.api.condition.OS
import org.junit.jupiter.api.io.TempDir

/**
 * `ci/readme-examples.ps1` (A.17 step 3) runs every PowerShell block of the README in both PowerShells, on the Windows
 * zip, and never touches the real user PATH or `%LOCALAPPDATA%\Programs`. This test reads both itself (the registry value
 * with its type), so it does not depend on the script's own check.
 */
@Tag("distribution")
@EnabledOnOs(OS.WINDOWS)
class ReadmeExamplesTest {
    @TempDir
    lateinit var dir: Path

    private fun run(vararg command: String): Pair<Int, String> {
        val output = Files.createTempFile(dir, "output", ".txt")
        val process = ProcessBuilder(*command).directory(CliFx.repoRoot.toFile()).redirectErrorStream(true).redirectOutput(output.toFile()).start()
        assertTrue(process.waitFor(TIMEOUT_MIN, TimeUnit.MINUTES), "${command.first()} did not finish")
        return process.exitValue() to String(Files.readAllBytes(output), Charsets.UTF_8)
    }

    /** The user PATH as it is stored, the names in `Programs`, and the time stamp of an installed CBOMatic. */
    private fun realMachine(): List<String> {
        val (code, path) = run("reg.exe", "query", "HKCU\\Environment", "/v", "Path")
        val programs = Paths.get(System.getenv("LOCALAPPDATA")).resolve("Programs")
        val names = if (Files.isDirectory(programs)) Files.list(programs).use { s -> s.map { it.name }.sorted().toList() } else emptyList()
        val installed = programs.resolve("cbomatic").takeIf { Files.exists(it) }?.let { Files.getLastModifiedTime(it).toString() }
        return listOf("$code $path", names.toString(), installed.toString())
    }

    private fun examples(readme: Path, work: Path): Pair<Int, String> = run(
        "pwsh.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", CliFx.repoRoot.resolve("ci").resolve("readme-examples.ps1").toString(),
        "-Zip", ReleaseZip.os.toString(), "-Readme", readme.toString(), "-Work", work.toString(),
    )

    @Test
    fun `every README block runs in both PowerShells and the real machine stays as it was`() {
        val before = realMachine()
        val work = dir.resolve("work")
        val (code, output) = examples(README, work)
        assertEquals(0, code, output)
        for (shell in listOf("pwsh", "powershell")) {
            assertTrue(Regex("(?m)^$shell: \\d+ README blocks ran, ").containsMatchIn(output), output)
            assertTrue(Files.isRegularFile(work.resolve("$shell/LocalAppData/Programs/cbomatic/bin/cbomatic.bat")), "installed in the sandbox")
        }
        assertEquals(before, realMachine())
    }

    @Test
    fun `a README that could change the machine is refused before anything runs`() {
        val before = realMachine()
        val good = Files.readString(README)
        val pathLine = good.lines().single { "SetEnvironmentVariable" in it }
        val changes = mapOf(
            "another PATH line" to good.replace(pathLine, pathLine.replace("'User'", "'Machine'")),
            "a second PATH line" to good.replace(pathLine, "$pathLine\n$pathLine"),
            "setx" to good.replace(pathLine, "$pathLine\nsetx CBOMATIC_TEST 1"),
            "the user profile" to good.replace(pathLine, "$pathLine\nNew-Item \"\$HOME\\cbomatic-test\""),
            "an indented block" to "$good\n  ```powershell\n  cbomatic version\n  ```\n",
        )
        for ((what, text) in changes) {
            assertNotEquals(good, text, what)
            val work = dir.resolve("refused")
            val (code, output) = examples(Files.writeString(dir.resolve("README.md"), text), work)
            assertNotEquals(0, code, "$what must stop the script\n$output")
            assertTrue("README: " in output, "$what\n$output")
            assertFalse(Files.exists(work), "$what: nothing may run")
        }
        assertEquals(before, realMachine())
    }

    private companion object {
        const val TIMEOUT_MIN = 15L
        val README: Path = CliFx.repoRoot.resolve("README.md")
    }
}
