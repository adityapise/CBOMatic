package dev.cbomatic.cli

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.util.zip.ZipFile
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail

/** The release archives of A.17, built by Gradle before the tests, and what the smoke tests do with them. */
object ReleaseZip {
    val version: String get() = property("cbomatic.dist.version")
    val jvm: Path get() = Paths.get(property("cbomatic.dist.jvm"))

    /** The zip with the bundled runtime for this machine's OS. */
    val os: Path get() = Paths.get(property("cbomatic.dist.os"))
    val java17: String get() = property("cbomatic.dist.java17")

    private fun property(name: String): String = System.getProperty(name) ?: fail("run through Gradle: $name is not set")

    /** The options of the goldens (A.18). */
    val goldenOptions: List<String> = listOf(
        "-o", OUT, "--reproducible", "--as-of", "2027-04-16", "--author", "Golden Test", "--supplier", "Golden Test",
    )
    private const val OUT = "out"

    /** Unzips [zip] below [target]; returns the archive's one root folder. Only for archives this build made. */
    fun unzip(zip: Path, target: Path): Path {
        ZipFile(zip.toFile()).use { archive ->
            for (entry in archive.entries()) {
                val file = target.resolve(entry.name).normalize()
                assertTrue(file.startsWith(target), entry.name)
                if (entry.isDirectory) {
                    Files.createDirectories(file)
                } else {
                    Files.createDirectories(file.parent)
                    archive.getInputStream(entry).use { Files.copy(it, file) }
                }
            }
        }
        val home = target.resolve(zip.fileName.toString().removeSuffix(".zip"))
        if (!InstalledCli.WINDOWS) {
            // java.util.zip does not restore Unix modes; DistributionContentsTest checks those in the archive.
            val programs = listOf("bin", "runtime/bin").map { home.resolve(it) }.filter { Files.isDirectory(it) }
                .flatMap { dir -> Files.list(dir).use { it.toList() } }
            // Not list + path: a Path is itself a collection of its name parts.
            programs.plusElement(home.resolve("runtime/lib/jspawnhelper")).filter { Files.exists(it) }.forEach { it.toFile().setExecutable(true) }
        }
        return home
    }

    /** The environment of a machine without Java: no `JAVA_HOME`, and a `PATH` on which no `java` can be found. */
    fun withoutJava(scratch: Path): (MutableMap<String, String>) -> Unit {
        val path = if (InstalledCli.WINDOWS) {
            val system = Paths.get(System.getenv("SystemRoot"))
            listOf(system.resolve("System32"), system)
        } else {
            // /usr/bin may hold a java; the launcher itself needs only dirname.
            val bin = Files.createDirectories(scratch.resolve("path"))
            val dirname = bin.resolve("dirname")
            if (!Files.exists(dirname)) Files.createSymbolicLink(dirname, Paths.get("/usr/bin/dirname"))
            listOf(bin)
        }
        for (dir in path) for (name in listOf("java", "java.exe")) assertTrue(!Files.exists(dir.resolve(name)), "$dir has a $name")
        val joined = path.joinToString(System.getProperty("path.separator"))
        return { env ->
            env.keys.removeAll { it.uppercase().let { name -> name == "PATH" || name.startsWith("JAVA") || name.startsWith("JDK") || name == "CLASSPATH" } }
            env["PATH"] = joined
        }
    }

    fun assertVersion(run: InstalledCli.Run) {
        assertEquals(0, run.code, run.stderr)
        assertEquals("CBOMatic $version", run.stdout.lines().first().trim())
        assertEquals("", run.stderr)
    }

    /** [run] scanned the demo bank app with [goldenOptions] in [cwd]: its output is golden #4, byte for byte. */
    fun assertDemoBankGolden(run: InstalledCli.Run, cwd: Path) {
        assertTrue(run.code in setOf(0, 5), "exit ${run.code}\n${run.stderr}")
        InstalledCli.assertResultLine(run.resultLine(), run.code, "$OUT/READ-ME-FIRST.txt")
        // The goldens hold the version of an ordinary build; a release build (-Pversion) differs from them in that text.
        if (version != Goldens.TOOL_VERSION) return
        OutputTree.read(Golden.DEMO_BANK.dir).difference(OutputTree.read(cwd.resolve(OUT)))?.let { fail("differs from golden demo-bank\n$it") }
    }

    val demoBank: Path get() = ZooFixtures.bin.resolve(Golden.DEMO_BANK.artefact)
}
