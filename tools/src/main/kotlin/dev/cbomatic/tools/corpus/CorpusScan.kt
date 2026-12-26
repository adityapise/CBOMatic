package dev.cbomatic.tools.corpus

import java.nio.file.Files
import java.nio.file.Paths
import java.util.Locale

/**
 * Scans the corpus apps and the protected zoo fixtures with the installed CLI, one at a time (memory), and writes
 * `<out>/<id>/` (the normal output tree) plus `<out>/runs.csv` (`id,exitCode,seconds`). Stops when an APK is missing,
 * its SHA-256 differs, or a scan ends without a report (exit 2 or 3).
 */
public object CorpusScan {
    /** Protected fixtures whose level and signals the validation report shows (A.18 section 4). */
    public val PROTECTED: List<String> = listOf("zoo-packer.apk", "zoo-strenc-r8.apk", "zoo-media.apk", "zoo-flutter.apk")

    /** Exit codes of a finished scan (A.6): ok, `--fail-on`, partial, coverage. */
    private val FINISHED = setOf(0, 1, 4, 5)

    /** `corpusScan <cliHome> <repoRoot> <cacheDir> <outDir> <asOf>`. */
    @JvmStatic
    public fun main(args: Array<String>) {
        require(args.size == 5) { "usage: corpusScan <cliHome> <repoRoot> <cacheDir> <outDir> <asOf>" }
        val (home, repo, cache, out) = args.take(4).map { Paths.get(it).toAbsolutePath().normalize() }
        val fixtures = PROTECTED.map { it.removeSuffix(".apk") to repo.resolve("fixtures").resolve("bin").resolve(it) }
            .filter { Files.isRegularFile(it.second) }
        val apps = CorpusManifest.load(repo.resolve("corpus").resolve("fdroid.csv")).map { it.id to it.cached(cache) }
        Files.createDirectories(out)
        val cli = CliScan(home, out.resolveSibling("tmp"))
        val runs = StringBuilder("id,exitCode,seconds\n")
        for ((id, apk) in fixtures + apps) {
            val start = System.nanoTime()
            val code = cli.run(apk, out.resolve(id), args[4])
            val seconds = String.format(Locale.ROOT, "%.1f", (System.nanoTime() - start) / 1e9)
            runs.append("$id,$code,$seconds\n")
            println("$id: exit $code after $seconds s")
            check(code in FINISHED) { "$id: the scan failed with exit $code" }
        }
        Files.writeString(out.resolve("runs.csv"), runs)
    }
}
