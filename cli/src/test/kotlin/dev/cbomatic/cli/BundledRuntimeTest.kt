package dev.cbomatic.cli

import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.io.TempDir

/**
 * §10 #15, A.17: the unzipped release archives do what the build does. The OS zip runs with its own runtime on a machine
 * without Java; the jvm zip runs on Java 17, the oldest supported version. Part of `:cli:distributionTest`.
 */
@Tag("distribution")
class BundledRuntimeTest {
    @TempDir
    lateinit var dir: Path

    private fun check(zip: Path, environment: (MutableMap<String, String>) -> Unit) {
        val work = Files.createDirectories(dir.resolve("work"))
        val cli = InstalledCli(work, ReleaseZip.unzip(zip, dir), environment)
        ReleaseZip.assertVersion(cli.run("version"))
        val scan = cli.run("scan", ReleaseZip.demoBank.toString(), *ReleaseZip.goldenOptions.toTypedArray())
        ReleaseZip.assertDemoBankGolden(scan, work)
    }

    @Test
    fun `the OS zip scans the demo bank app with the bundled runtime and no Java on the machine`() =
        check(ReleaseZip.os, ReleaseZip.withoutJava(dir))

    @Test
    fun `the jvm zip scans the demo bank app on Java 17`() {
        val clean = ReleaseZip.withoutJava(dir)
        check(ReleaseZip.jvm) { env ->
            clean(env)
            env["JAVA_HOME"] = ReleaseZip.java17
        }
    }
}
