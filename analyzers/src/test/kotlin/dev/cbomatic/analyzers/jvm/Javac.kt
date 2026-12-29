package dev.cbomatic.analyzers.jvm

import java.nio.file.Files
import java.nio.file.Path
import javax.tools.ToolProvider
import kotlin.io.path.extension
import kotlin.io.path.invariantSeparatorsPathString
import kotlin.io.path.readBytes

/** Class files compiled in the test with the JDK's own compiler. */
object Javac {
    /** Source by class name (`com/bank/Login`) to class file bytes by entry name. */
    @OptIn(kotlin.io.path.ExperimentalPathApi::class)
    fun compile(sources: Map<String, String>, release: Int = 17): Map<String, ByteArray> {
        val dir = Files.createTempDirectory("javac")
        try {
            val files = sources.map { (name, text) ->
                val f = dir.resolve("src/$name.java")
                Files.createDirectories(f.parent)
                Files.writeString(f, text).toString()
            }
            val out = dir.resolve("out")
            val args = listOf("--release", "$release", "-d", out.toString()) + files
            check(ToolProvider.getSystemJavaCompiler().run(null, null, null, *args.toTypedArray()) == 0) { "javac failed" }
            return Files.walk(out).use { walk ->
                walk.filter { it.extension == "class" }.toList().associate { p: Path -> out.relativize(p).invariantSeparatorsPathString to p.readBytes() }
            }
        } finally {
            java.nio.file.Files.walk(dir).use { w -> w.toList().asReversed().forEach(Files::delete) }
        }
    }
}
