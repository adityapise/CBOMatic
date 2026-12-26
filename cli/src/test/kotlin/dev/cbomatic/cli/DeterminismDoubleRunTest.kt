package dev.cbomatic.cli

import dev.cbomatic.engine.runner.ChildLauncher
import dev.cbomatic.engine.runner.DefaultChildLauncher
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.fail
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource

/**
 * §8.10 rule 8, A.18 `determinism` row (`./gradlew :cli:determinismTest`): two scans, `--jobs 1` and `--jobs 4`, in a
 * hostile environment, must be byte-identical except `scan.log`. The task runs this JVM, and so the child, on JDK 17
 * (Windows) or JDK 25 (elsewhere). Both runs must also equal the golden, which ties the JDKs and OSes together.
 */
@Tag("determinism")
class DeterminismDoubleRunTest {
    @TempDir
    lateinit var dir: Path

    private val windows = System.getProperty("os.name").startsWith("Windows")

    private val hostileFlags = listOf(
        "-Duser.language=tr",
        "-Duser.timezone=Asia/Kolkata",
        if (windows) "-Dfile.encoding=Cp1252" else "-Dfile.encoding=COMPAT",
    )

    /**
     * Adds the hostile flags behind the runner's own `-D` flags in `child.args`; the last one wins. The child also
     * prints its properties on stderr, so they reach `scan.log` and the test can prove that the flags took effect.
     */
    private val hostileLauncher = ChildLauncher { argsFile, tempDir ->
        val lines = Files.readAllLines(argsFile)
        val classPath = lines.indexOf("-cp")
        Files.write(argsFile, lines.take(classPath) + hostileFlags + "-XshowSettings:properties" + lines.drop(classPath))
        DefaultChildLauncher.start(argsFile, tempDir)
    }

    private fun scan(golden: Golden, jobs: Int): OutputTree {
        val cwd = Files.createDirectory(dir.resolve("jobs$jobs"))
        val out = Goldens.scan(golden, cwd, "--jobs", jobs.toString(), launcher = hostileLauncher)
        val log = Files.readString(out.resolve(OutputFolder.SCAN_LOG))
        assertContains(log, "user.language = tr")
        assertContains(log, "user.timezone = Asia/Kolkata")
        // On JDK 18+ COMPAT is replaced by the platform's encoding, so only Cp1252 can be checked by name.
        if (windows) assertContains(log, "file.encoding = Cp1252")
        return OutputTree.read(out)
    }

    @ParameterizedTest
    @EnumSource(Golden::class, names = ["ZOO_KOTLIN_R8", "ZOO_KOTLIN_R8_AAB"])
    fun `jobs 1 and jobs 4 are byte-identical in a hostile environment`(golden: Golden) {
        assertEquals("tr", Locale.getDefault().language, "run through ./gradlew :cli:determinismTest")
        assertEquals(if (windows) 17 else 25, Runtime.version().feature())
        val one = scan(golden, 1)
        val four = scan(golden, 4)
        one.difference(four)?.let { fail("--jobs 1 (expected) and --jobs 4 (actual) differ\n$it") }
        OutputTree.read(golden.dir).difference(one)?.let { fail("differs from golden ${golden.folder}\n$it") }
    }
}
