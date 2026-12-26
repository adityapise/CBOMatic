package dev.cbomatic.tools.corpus

import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.util.concurrent.TimeUnit

/** Runs `cbomatic scan` of the installed CLI in [home] with the same command line as `bin/cbomatic`, without the platform's shell. */
internal class CliScan(private val home: Path, private val temp: Path) {
    /** A `--reproducible` scan of [input] into [out] (replaced if it is there); returns the exit code. */
    fun run(input: Path, out: Path, asOf: String, vararg options: String): Int {
        Files.createDirectories(temp)
        val command = listOf(
            Paths.get(System.getProperty("java.home"), "bin", "java").toString(), "-Xmx512m", "--enable-native-access=ALL-UNNAMED",
            "-Dcbomatic.home=$home", "-cp", home.resolve("lib").toString() + File.separator + "*", "dev.cbomatic.cli.MainKt",
            "scan", input.toString(), "-o", out.toString(), "--force", "--reproducible", "--as-of", asOf, "--quiet", *options,
        )
        val builder = ProcessBuilder(command).inheritIO()
        for (name in listOf("TMP", "TEMP", "TMPDIR")) builder.environment()[name] = temp.toString()
        val process = builder.start()
        if (!process.waitFor(TIMEOUT_MINUTES, TimeUnit.MINUTES)) {
            process.destroyForcibly()
            error("${input.fileName}: no result after $TIMEOUT_MINUTES minutes")
        }
        return process.exitValue()
    }

    private companion object {
        const val TIMEOUT_MINUTES = 30L
    }
}

/** The APK of this app in the corpus [cache]; stops when it is missing or is not the pinned file. */
internal fun CorpusApp.cached(cache: Path): Path {
    val apk = cache.resolve(fileName)
    require(Files.isRegularFile(apk)) { "$id: $fileName is not in the corpus cache; run corpus/fetch.sh" }
    require(sha256Of(apk) == sha256) { "$id: SHA-256 differs from corpus/fdroid.csv; run corpus/fetch.sh" }
    return apk
}
