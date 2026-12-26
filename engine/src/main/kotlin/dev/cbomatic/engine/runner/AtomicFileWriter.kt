package dev.cbomatic.engine.runner

import java.io.BufferedOutputStream
import java.io.IOException
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption

/** An output file could not be renamed into place after the retries (§8.1): `CBM-E010`, exit 3, no outputs promised. */
public class OutputWriteException(public val relativePath: String) : RuntimeException("$CODE $relativePath") {
    public companion object {
        public const val CODE: String = "CBM-E010"
    }
}

/**
 * Atomic output writes (§8.1 "Atomic writes"): each file goes to `<name>.part` next to its target and is then renamed.
 * A OneDrive or antivirus lock makes the rename fail; it is retried [retries] times (3, design §8.1) [pauseMs] apart,
 * then [OutputWriteException] (`CBM-E010`). The `.part` file is removed on failure. [move] and [sleep] are replaceable
 * so tests can simulate a locked target without waiting.
 */
public class AtomicFileWriter(
    private val retries: Int = RETRIES,
    private val pauseMs: Long = PAUSE_MS,
    private val move: (Path, Path) -> Unit = { from, to -> Files.move(from, to, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE) },
    private val sleep: (Long) -> Unit = { Thread.sleep(it) },
) {
    /** Number of rename attempts of the last [write] (for tests). */
    public var lastAttempts: Int = 0
        private set

    /** Writes [bytes] to [relative] (`/`-separated, the tool's own fixed names) below [outDir]. */
    public fun write(outDir: Path, relative: String, bytes: ByteArray): Unit = write(outDir, relative) { it.write(bytes) }

    /**
     * Writes what [content] puts into the stream to [relative] below [outDir], so a large file never exists in memory.
     * [content] must not close the stream. If [content] fails, the `.part` file is removed and the target is untouched.
     */
    public fun write(outDir: Path, relative: String, content: (OutputStream) -> Unit) {
        val target = relative.split('/').fold(outDir) { p, part -> p.resolve(part) }
        val part = target.resolveSibling(target.fileName.toString() + PART)
        var complete = false
        try {
            Files.createDirectories(target.parent)
            BufferedOutputStream(Files.newOutputStream(part), BUFFER_BYTES).use(content)
            complete = true
        } catch (_: IOException) {
            throw OutputWriteException(relative)
        } finally {
            if (!complete) deletePart(part)
        }
        lastAttempts = 0
        repeat(retries + 1) { i ->
            lastAttempts = i + 1
            try {
                move(part, target)
                return
            } catch (_: IOException) {
                if (i < retries) sleep(pauseMs)
            }
        }
        deletePart(part)
        throw OutputWriteException(relative)
    }

    private fun deletePart(part: Path) {
        try {
            Files.deleteIfExists(part)
        } catch (_: IOException) {
            // Left for the user; the error of the write names the file.
        }
    }

    public companion object {
        /** Retries after the first rename attempt (§8.1: "retry rename 3×"). */
        public const val RETRIES: Int = 3
        public const val PAUSE_MS: Long = 200L
        public const val PART: String = ".part"
        private const val BUFFER_BYTES = 1 shl 16
    }
}
