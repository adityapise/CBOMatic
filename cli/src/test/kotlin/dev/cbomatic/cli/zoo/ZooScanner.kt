package dev.cbomatic.cli.zoo

import dev.cbomatic.api.Inventory
import dev.cbomatic.api.OutputRequest
import dev.cbomatic.api.OutputSuite
import dev.cbomatic.api.UnknownSigningBlock
import dev.cbomatic.cli.CliFx
import dev.cbomatic.engine.child.ChildMain
import dev.cbomatic.engine.runner.ChildLauncher
import dev.cbomatic.engine.runner.TempLayout
import dev.cbomatic.outputs.DefaultOutputSuite
import java.io.InputStream
import java.io.OutputStream
import java.net.URL
import java.nio.file.Files
import java.nio.file.Path
import java.time.LocalDate
import java.util.Collections
import java.util.Enumeration
import java.util.concurrent.atomic.AtomicReference
import kotlin.io.path.createTempDirectory
import kotlin.io.path.writeText

/** What the zoo test checks of one scan: the inventory, and the unknown signing blocks, which are not part of it. */
internal data class ZooScan(val inventory: Inventory, val unknownSigningBlocks: List<UnknownSigningBlock>)

/**
 * Scans one artefact through the real CLI and returns what the output writers were given. The scan's child runs in this
 * JVM instead of its own, so that the inventory is still an object; everything else is the normal path.
 */
internal object ZooScanner {
    /** Filled by [CapturingSuite]; one scan at a time ([scan] is synchronized). */
    val captured = AtomicReference<ZooScan>()

    @Synchronized
    fun scan(artefact: Path, asOf: LocalDate): ZooScan {
        captured.set(null)
        val cwd = createTempDirectory("zoo")
        try {
            val args = arrayOf("scan", artefact.toAbsolutePath().toString(), "-o", "out", "--as-of", asOf.toString(), "--reproducible")
            val (code, rec) = CliFx.unchecked(cwd, *args, launcher = InThisJvm(cwd))
            return checkNotNull(captured.get()) { "exit $code and no inventory:\n${rec.errText}" }
        } finally {
            cwd.toFile().deleteRecursively()
        }
    }

    /** Runs [ChildMain] on the calling thread; its `ServiceLoader` finds [CapturingSuite] instead of the normal writers. */
    private class InThisJvm(private val dir: Path) : ChildLauncher {
        override fun start(argsFile: Path, tempDir: Path): Process {
            val service = dir.resolve("service").also { it.writeText(CapturingSuite::class.java.name) }
            val thread = Thread.currentThread()
            val normal = thread.contextClassLoader
            thread.contextClassLoader = OneSuiteLoader(normal, service.toUri().toURL())
            try {
                return Finished(ChildMain.run(tempDir.resolve(TempLayout.JOB)))
            } finally {
                thread.contextClassLoader = normal
            }
        }
    }

    private class OneSuiteLoader(parent: ClassLoader, private val service: URL) : ClassLoader(parent) {
        override fun getResources(name: String): Enumeration<URL> =
            if (name == "META-INF/services/${OutputSuite::class.java.name}") Collections.enumeration(listOf(service)) else super.getResources(name)
    }

    /** A process that has already ended with [code] and printed nothing. */
    private class Finished(private val code: Int) : Process() {
        override fun getOutputStream(): OutputStream = OutputStream.nullOutputStream()
        override fun getInputStream(): InputStream = InputStream.nullInputStream()
        override fun getErrorStream(): InputStream = InputStream.nullInputStream()
        override fun waitFor(): Int = code
        override fun exitValue(): Int = code
        override fun destroy() = Unit
    }
}

/** The normal writers, which also hand their input to [ZooScanner]. */
internal class CapturingSuite : OutputSuite by DefaultOutputSuite() {
    private val normal = DefaultOutputSuite()

    override fun write(inv: Inventory, request: OutputRequest, sink: (String, (OutputStream) -> Unit) -> Unit) {
        ZooScanner.captured.set(ZooScan(inv, request.unknownSigningBlocks))
        normal.write(inv, request, sink)
    }
}
