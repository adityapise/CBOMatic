package dev.cbomatic.engine.ingest

import dev.cbomatic.engine.runner.FileRetry
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.AccessDeniedException
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.StandardOpenOption

/** A spilled temp file was removed or locked (likely antivirus): `CBM-W002`, not a generic failure (§11.3). */
public class TempFileUnavailableException(public val entry: String) : IOException("$CODE $entry") {
    public companion object {
        public const val CODE: String = "CBM-W002"
    }
}

/** Random-access bytes behind a [ZipArchive]: the input file, an in-memory nested archive, or a spilled file. */
public interface ByteSource : AutoCloseable {
    public val size: Long

    /** Positional read; returns -1 at the end. */
    public fun read(dst: ByteBuffer, pos: Long): Int

    /** A source for one entry stream; the caller closes it. Shared sources return a non-closing view. */
    public fun forStream(): ByteSource = Shared(this)

    private class Shared(private val s: ByteSource) : ByteSource {
        override val size: Long get() = s.size

        override fun read(dst: ByteBuffer, pos: Long): Int = s.read(dst, pos)

        override fun close(): Unit = Unit
    }
}

/** The top-level input: one channel, positional reads are thread-safe; no memory mapping (§11.3). */
public class FileSource(path: Path) : ByteSource {
    private val ch = FileChannel.open(path, StandardOpenOption.READ)
    override val size: Long = ch.size()

    override fun read(dst: ByteBuffer, pos: Long): Int = ch.read(dst, pos)

    override fun close() {
        ch.close()
    }
}

/** A nested archive of at most 64 MB, held in memory (§4.6). */
public class ArraySource(private val bytes: ByteArray) : ByteSource {
    override val size: Long = bytes.size.toLong()

    override fun read(dst: ByteBuffer, pos: Long): Int {
        if (pos >= bytes.size) return -1
        val n = minOf(dst.remaining().toLong(), bytes.size - pos).toInt()
        dst.put(bytes, pos.toInt(), n)
        return n
    }

    override fun close(): Unit = Unit
}

/**
 * A nested archive spilled to the private temp dir. Parsing uses one channel that is closed right after;
 * every entry stream opens the file again, so a file removed or locked meanwhile gives [TempFileUnavailableException].
 */
public class SpilledSource(private val path: Path, private val label: String) : ByteSource {
    override val size: Long = path.toFile().length()
    private var parseChannel: FileChannel? = open()

    private fun open(): FileChannel {
        var ch: FileChannel? = null
        val ok = try {
            FileRetry.attempt { ch = FileChannel.open(path, StandardOpenOption.READ) }
        } catch (_: AccessDeniedException) {
            false
        } catch (_: NoSuchFileException) {
            false
        }
        return if (ok) checkNotNull(ch) else throw TempFileUnavailableException(label)
    }

    override fun read(dst: ByteBuffer, pos: Long): Int = (parseChannel ?: throw TempFileUnavailableException(label)).read(dst, pos)

    /** Closes the parse channel; later reads go through [forStream]. */
    public fun releaseParseChannel() {
        parseChannel?.close()
        parseChannel = null
    }

    override fun forStream(): ByteSource {
        val ch = open()
        return object : ByteSource {
            override val size: Long = this@SpilledSource.size

            override fun read(dst: ByteBuffer, pos: Long): Int = ch.read(dst, pos)

            override fun close() {
                ch.close()
            }
        }
    }

    override fun close() {
        releaseParseChannel()
    }
}
