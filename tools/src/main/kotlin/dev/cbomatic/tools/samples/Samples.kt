package dev.cbomatic.tools.samples

import dev.cbomatic.tools.corpus.CliScan
import dev.cbomatic.tools.corpus.CorpusManifest
import dev.cbomatic.tools.corpus.cached
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths

/**
 * Writes the published sample outputs `samples/<name>/` (DESIGN §3.10, Appendix E launch kit #5) with the installed CLI.
 * The scans go to a work folder first; `samples/` changes only when all of them ended with the expected exit code.
 * Hand-written files in `samples/` (supplement, cover letter, README, index page) are never touched.
 */
public object Samples {
    /** What a scan writes into its output folder. */
    private val GENERATED = listOf("READ-ME-FIRST.txt", "internal", "submission")

    /** The one output file that differs between two runs (§8.10). */
    private const val SCAN_LOG = "internal/scan.log"

    private class Sample(val name: String, val input: Path, val exitCode: Int, vararg val options: String)

    /** `samples <cliHome> <repoRoot> <cacheDir> <workDir> <asOf>`. */
    @JvmStatic
    public fun main(args: Array<String>) {
        require(args.size == 5) { "usage: samples <cliHome> <repoRoot> <cacheDir> <workDir> <asOf>" }
        val (home, repo, cache, work) = args.take(4).map { Paths.get(it).toAbsolutePath().normalize() }
        val target = repo.resolve("samples")
        val demoBank = repo.resolve("fixtures").resolve("bin").resolve("demo-bank-r8-universal.apk")
        val supplement = target.resolve("demo-bank-filled").resolve("supplement.yaml")
        val flutter = CorpusManifest.load(repo.resolve("corpus").resolve("fdroid.csv")).single { it.flutter }.cached(cache)
        val reactNative = repo.resolve("fixtures").resolve("demo-react-native").resolve("demo-react-native.apk")
        val samples = listOf(
            Sample("demo-bank", demoBank, 0),
            // No Play Store and no protector in this story: the vendor hands over the APK itself (docs/which-file.md).
            Sample("demo-bank-filled", demoBank, 0, "--supplement", supplement.toString(), "--artefact-role", "shipped"),
            Sample("honest-coverage", flutter, 5), // 5: MINIMAL coverage
            Sample("react-native", reactNative, 5), // our own test app; MINIMAL, the JavaScript bundle is the larger part
        )
        val cli = CliScan(home, work.resolve("tmp"))
        for (s in samples) {
            val code = cli.run(s.input, work.resolve(s.name), args[4], *s.options)
            check(code == s.exitCode) { "${s.name}: exit $code instead of ${s.exitCode}; samples/ is unchanged" }
        }
        for (s in samples) {
            publish(work.resolve(s.name), target.resolve(s.name))
            println("samples/${s.name}: written")
        }
    }

    /** Replaces the scan output in [sample] by that in [scan], without `scan.log`; other files in [sample] stay. */
    internal fun publish(scan: Path, sample: Path) {
        for (name in GENERATED) {
            files(sample.resolve(name)).forEach { Files.delete(it) }
            for (file in files(scan.resolve(name))) {
                val relative = scan.relativize(file).joinToString("/")
                if (relative == SCAN_LOG) continue
                val copy = sample.resolve(relative)
                Files.createDirectories(copy.parent)
                Files.copy(file, copy)
            }
        }
    }

    /** [path] itself or the files below it; empty when it does not exist. */
    private fun files(path: Path): List<Path> =
        if (Files.exists(path)) Files.walk(path).use { s -> s.filter { Files.isRegularFile(it) }.sorted().toList() } else emptyList()
}
