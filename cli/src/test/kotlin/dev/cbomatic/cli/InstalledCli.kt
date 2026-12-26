package dev.cbomatic.cli

import java.io.InputStream
import java.nio.file.Path
import java.nio.file.Paths
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * The installed launcher (`:cli:installDist`, A.17) with [cwd] as working directory: what a user runs. [home] can be an
 * unzipped release archive instead, and [environment] what that archive finds on the user's machine.
 */
class InstalledCli(
    private val cwd: Path,
    private val home: Path = install,
    private val environment: (MutableMap<String, String>) -> Unit = { it["JAVA_HOME"] = System.getProperty("java.home") },
) {
    data class Run(val code: Int, val stdout: String, val stderr: String) {
        /** The one stdout line of a scan with outputs (§8.8); fails when stdout holds anything else. */
        fun resultLine(): String {
            val lines = stdout.split('\n').map { it.removeSuffix("\r") }.filter { it.isNotEmpty() }
            assertEquals(1, lines.size, "stdout must hold exactly the result line:\n$stdout\nstderr:\n$stderr")
            return lines.single()
        }
    }

    /** Runs `cbomatic` [args]; [meanwhile] is called once, right after the start. Every CBOM below [cwd] must then be valid. */
    fun run(vararg args: String, meanwhile: (Process) -> Unit = {}): Run {
        val bin = home.resolve("bin")
        val command = if (WINDOWS) listOf("cmd.exe", "/c", bin.resolve("cbomatic.bat").toString()) else listOf("/bin/sh", bin.resolve("cbomatic").toString())
        return start(command + args, meanwhile)
    }

    /** Runs any [command] line that starts the launcher (e.g. through PowerShell) in the same folder and environment. */
    fun start(command: List<String>, meanwhile: (Process) -> Unit = {}): Run {
        val pb = ProcessBuilder(command).directory(cwd.toFile())
        environment(pb.environment())
        pb.environment().remove("CBOMATIC_HEAP")
        val p = pb.start()
        val out = Drain(p.inputStream)
        val err = Drain(p.errorStream)
        meanwhile(p)
        if (!p.waitFor(TIMEOUT_MIN, TimeUnit.MINUTES)) {
            p.destroyForcibly()
            fail("launcher did not finish")
        }
        CbomCheck.assertAllValid(cwd)
        return Run(p.exitValue(), out.text(), err.text())
    }

    /** Reads a whole stream on its own thread, so the process never blocks on a full pipe. */
    private class Drain(stream: InputStream) {
        private val buf = StringBuilder()
        private val thread = Thread { buf.append(String(stream.readAllBytes(), Charsets.UTF_8)) }.apply { start() }

        fun text(): String {
            thread.join()
            return buf.toString()
        }
    }

    companion object {
        private const val TIMEOUT_MIN = 5L
        val WINDOWS: Boolean = System.getProperty("os.name").startsWith("Windows")
        private val install: Path by lazy { Paths.get(System.getProperty("cbomatic.install") ?: fail("run through Gradle (needs :cli:installDist)")) }

        /** [line] is the result line of a scan that ended with [code] and wrote [readMe] (relative path, `/`-separated). */
        fun assertResultLine(line: String, code: Int, readMe: String) {
            assertTrue(line.startsWith("CBOMatic: ") && line.contains(" assets, ") && line.contains("; exit $code - "), line)
            val path = if (WINDOWS) readMe.replace('/', '\\') else readMe
            assertTrue(line.endsWith(" -> $path"), "expected path $path in: $line")
        }
    }
}
