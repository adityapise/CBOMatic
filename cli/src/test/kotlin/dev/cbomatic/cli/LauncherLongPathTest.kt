package dev.cbomatic.cli

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import kotlin.test.assertEquals
import kotlin.test.fail
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.condition.EnabledOnOs
import org.junit.jupiter.api.condition.OS
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource

/**
 * §12, A.17 step 3: the Windows zip works when it is unzipped into a folder with a long path with spaces, started from
 * both PowerShells, with its bundled runtime and no Java on the machine.
 *
 * The path has 190 characters, not the 200 of the design: Temurin 25.0.5.1 starts only when the path of the program
 * folder itself (this path, `\` and `cbomatic-<version>-windows-x64`) has at most 223 characters (measured; beyond that
 * `java.exe` cannot load `jvm.dll`). `README.txt` in the zip states the same 190.
 */
@Tag("distribution")
@EnabledOnOs(OS.WINDOWS)
class LauncherLongPathTest {
    @TempDir
    lateinit var dir: Path

    @ParameterizedTest
    @ValueSource(strings = ["pwsh.exe", "powershell.exe"])
    fun `version and a scan from a long path with spaces`(shell: String) {
        val folder = Files.createDirectory(dir.resolve(padding(PATH_LENGTH - dir.toString().length - 1)))
        assertEquals(PATH_LENGTH, folder.toString().length)
        val launcher = ReleaseZip.unzip(ReleaseZip.os, folder).resolve("bin").resolve("cbomatic.bat")
        val work = Files.createDirectories(dir.resolve("work"))
        val cli = InstalledCli(work, environment = ReleaseZip.withoutJava(dir))
        val program = onPath(shell)
        fun launch(args: List<String>): InstalledCli.Run {
            val line = (listOf(launcher.toString()) + args).joinToString(" ") { "'" + it.replace("'", "''") + "'" }
            return cli.start(listOf(program, "-NoProfile", "-NonInteractive", "-Command", "& $line; exit \$LASTEXITCODE"))
        }
        ReleaseZip.assertVersion(launch(listOf("version")))
        ReleaseZip.assertDemoBankGolden(launch(listOf("scan", ReleaseZip.demoBank.toString()) + ReleaseZip.goldenOptions), work)
    }

    /** A folder name of [length] characters; Windows drops a space at the end of a name, so it ends in a letter. */
    private fun padding(length: Int): String = "cbomatic test path with spaces ".repeat(length / 31 + 1).take(length - 1) + "x"

    private fun onPath(program: String): String = System.getenv("PATH").split(';').filter { it.isNotBlank() }
        .map { Paths.get(it.trim('"')).resolve(program) }.firstOrNull { Files.exists(it) }?.toString() ?: fail("$program is not on the PATH")

    private companion object {
        const val PATH_LENGTH = 190
    }
}
