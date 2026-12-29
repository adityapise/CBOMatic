package dev.cbomatic.cli

import dev.cbomatic.engine.runner.ChildJvmRunner
import dev.cbomatic.engine.runner.ChildLauncher
import dev.cbomatic.engine.runner.DefaultChildLauncher
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale
import kotlin.test.assertTrue

/** The end-to-end goldens (§10 #10, A.18; the two library ones A03a): [folder] is below `cli/src/test/resources/golden/`. */
enum class Golden(val folder: String, val artefact: String) {
    ZOO_KOTLIN_DEBUG("zoo-kotlin-debug", "zoo-kotlin-debug.apk"),
    ZOO_KOTLIN_R8("zoo-kotlin-r8", "zoo-kotlin-r8.apk"),
    ZOO_KOTLIN_R8_AAB("zoo-kotlin-r8-aab", "zoo-kotlin-r8.aab"),
    DEMO_BANK("demo-bank", "demo-bank-r8-universal.apk"),

    /** Built from `fixtures/demo-sdk` by its `build.sh`, so not under `fixtures/bin/`. */
    DEMO_SDK_AAR("demo-sdk-aar", "../demo-sdk/demo-sdk.aar"),
    DEMO_SDK_JAR("demo-sdk-jar", "../demo-sdk/demo-sdk.jar"),
    ;

    /** The files a scan of [artefact] writes. */
    val files: List<String> get() = OutputTree.FILES

    val dir: Path get() = Goldens.root.resolve(folder)
}

/** Runs the golden scans and reads/writes the checked-in trees (in the source folder, not on the class path). */
object Goldens {
    val root: Path = CliFx.repoRoot.resolve("cli").resolve("src").resolve("test").resolve("resources").resolve("golden")
    val updating: Boolean = System.getProperty("cbomatic.updateGoldens") == "true"

    const val UPDATE_HINT: String = "if the change is intended: ./gradlew test -PupdateGoldens, then review the diff"

    /**
     * §8.10 rule 6: tests inject the tool version, so a release build (`-Pversion=0.1.0`) has the same goldens as a
     * local build. This is the default version in `cli/build.gradle.kts`.
     */
    const val TOOL_VERSION: String = "0.1.0-dev"
    private const val OUT = "out"
    private val options = arrayOf("--author", "Golden Test", "--supplier", "Golden Test")

    /** The library goldens need the switch that v0.1.2 ships off; app goldens run as shipped. */
    fun launcherOf(golden: Golden): ChildLauncher =
        if (golden == Golden.DEMO_SDK_AAR || golden == Golden.DEMO_SDK_JAR) OpenLibraryScan else DefaultChildLauncher

    /** Scans [golden]'s artefact with the A.18 options in [cwd]; returns the output folder. */
    fun scan(golden: Golden, cwd: Path, vararg extra: String, launcher: ChildLauncher = launcherOf(golden)): Path =
        scan(golden.artefact, cwd, *options, *extra, launcher = launcher)

    /** A `--reproducible --as-of` [asOf] scan of the fixture [artefact] in [cwd] by a tool of version [version]; returns the output folder. */
    fun scan(
        artefact: String,
        cwd: Path,
        vararg options: String,
        launcher: ChildLauncher = DefaultChildLauncher,
        version: String = TOOL_VERSION,
        asOf: String = "2027-04-16",
    ): Path {
        val rec = CliFx.Recorded()
        val runner = ScanRunner { o, log, progress ->
            ChildJvmRunner(launcher = launcher, log = log, progress = progress, clock = CliFx.clock)
                .run(o.copy(toolInfo = o.toolInfo.copy(version = version)))
        }
        val executor = DefaultScanExecutor(rec.console, CliFx.clock, cwd, runner)
        val args = arrayOf("scan", ZooFixtures.bin.resolve(artefact).toString(), "-o", OUT, "--reproducible", "--as-of", asOf, *options)
        val library = artefact.endsWith(".aar") || artefact.endsWith(".jar")
        val code = withLibraryScan(library) { Cli(rec.console, CliFx.clock, cwd, { null }, executor).run(args) }
        // 0, or 5 for MINIMAL coverage (the --fail-on-coverage default, which A.18 keeps); the golden pins which one,
        // since summary.json records it.
        assertTrue(code in setOf(0, 5), "scan of $artefact: exit $code\n${rec.errText}")
        CbomCheck.assertAllValid(cwd)
        return cwd.resolve(OUT)
    }

    /** Makes [golden]'s folder equal to [tree]; golden files that are no longer written are removed. */
    fun write(golden: Golden, tree: OutputTree) {
        if (Files.isDirectory(golden.dir)) {
            (OutputTree.read(golden.dir).files.keys - tree.files.keys).forEach { Files.delete(golden.dir.resolve(it)) }
        }
        for ((name, bytes) in tree.files) {
            val file = golden.dir.resolve(name)
            Files.createDirectories(file.parent)
            Files.write(file, bytes)
        }
    }
}

/** Finds local paths and the user name in outputs (§8.10 rule 4). */
object LocalTraces {
    private val patterns = listOf(
        Regex("(?<![A-Za-z0-9])[A-Za-z]:[\\\\/]"),
        Regex("(?<![A-Za-z0-9._-])/(home|Users|tmp|root|var/folders|private/var)/"),
        Regex("\\\\Users\\\\|AppData|file:/"),
    )

    /** Account names of CI images and containers that are also ordinary words in a report ("root certificate"). */
    private val genericUsers = setOf("root", "runner", "runneradmin", "user", "admin", "test")

    /** Every hit as `file:line: text`; [folders] are the run's own folders, checked besides the usual ones. */
    fun find(tree: OutputTree, folders: List<Path> = emptyList(), user: String = System.getProperty("user.name")): List<String> {
        val usual = listOf(CliFx.repoRoot, Path.of(System.getProperty("user.home")), Path.of(System.getProperty("java.io.tmpdir")))
        val known = listOf(folders, usual).flatten()
            .map { it.toAbsolutePath().normalize() }.filter { it.nameCount > 0 }
            .flatMap { listOf(it.toString(), it.toString().replace('\\', '/'), it.toString().replace("\\", "\\\\")) }.distinct()
            .map { Regex(Regex.escape(it), RegexOption.IGNORE_CASE) }
        val name = if (user.lowercase(Locale.ROOT) in genericUsers) {
            emptyList()
        } else {
            listOf(Regex("(?<![A-Za-z0-9])${Regex.escape(user)}(?![A-Za-z0-9])", RegexOption.IGNORE_CASE))
        }
        return tree.files.flatMap { (file, bytes) ->
            bytes.toString(Charsets.UTF_8).split('\n').flatMapIndexed { i, line ->
                (patterns + known + name).mapNotNull { it.find(line) }.map { "$file:${i + 1}: ${it.value}" }
            }
        }
    }
}
