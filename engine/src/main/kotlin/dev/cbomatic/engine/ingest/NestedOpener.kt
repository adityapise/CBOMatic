package dev.cbomatic.engine.ingest

import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.Limits
import dev.cbomatic.api.ObjectLimits
import dev.cbomatic.engine.runner.FileRetry
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.security.MessageDigest

/**
 * Opens archives nested in an archive (§4.6): in memory while all of them together stay within [IN_MEMORY_BYTES] (the
 * parent runs these checks in 512 MB), else spilled to the private temp dir under a content-hash name. Nesting depth
 * (`--max-depth`, top level = 1), the nested-archive count (A.5) and `--max-entries` over all nested archives are
 * enforced here, so no caller can recurse past them.
 */
public class NestedOpener(private val limits: Limits, private val objectLimits: ObjectLimits, private val spillDir: Path?) {
    private var opened = 0
    private var inMemory = 0L
    private var entries = 0
    private val signalList = mutableListOf<CoverageSignal>()

    /** `LIMIT-HIT` signals for containers that were skipped. */
    public val signals: List<CoverageSignal> get() = signalList

    /** Spilled sources, for tests and for releasing parse channels. */
    public val spilled: MutableList<SpilledSource> = mutableListOf()

    /** Opens [e] of [parent] as an archive at [depth]; null (with a signal) when a limit stops it. */
    public fun open(parent: ZipArchive, e: ZipEntryRecord, depth: Int, label: String): ZipArchive? {
        if (depth > limits.maxDepth) {
            signalList += CoverageSignal(IngestCodes.LIMIT_HIT, "LIMIT-DEPTH", CoverageLevel.REDUCED, listOf(label))
            return null
        }
        if (++opened > objectLimits.nestedArchivesTotal) {
            signalList += CoverageSignal(IngestCodes.LIMIT_HIT, "LIMIT-NESTED", CoverageLevel.REDUCED, listOf(label))
            return null
        }
        val fits = e.uncompressedSize <= IN_MEMORY_BYTES - inMemory
        val source = if (fits) ArraySource(parent.bytes(e, IN_MEMORY_BYTES)) else spill(parent, e, label)
        if (fits) inMemory += e.uncompressedSize
        val archive = ZipArchive.open(source, limits.copy(maxEntries = limits.maxEntries - entries), parent.inflationCounter, "$label!/")
        entries += archive.entries.size
        if (source is SpilledSource) source.releaseParseChannel()
        return archive
    }

    private fun spill(parent: ZipArchive, e: ZipEntryRecord, label: String): SpilledSource {
        val dir = Files.createDirectories(checkNotNull(spillDir) { "no temp dir for a nested archive over 64 MB" })
        val part = Files.createTempFile(dir, "spill-", ".part")
        val md = MessageDigest.getInstance("SHA-256")
        parent.open(e).use { input ->
            Files.newOutputStream(part).use { out ->
                val buf = ByteArray(BUF)
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    md.update(buf, 0, n)
                    out.write(buf, 0, n)
                }
            }
        }
        val target = dir.resolve(md.digest().joinToString("") { "%02x".format(it) } + ".zip")
        if (Files.exists(target)) {
            FileRetry.attempt { Files.deleteIfExists(part) }
        } else {
            Files.move(part, target, StandardCopyOption.ATOMIC_MOVE)
        }
        return SpilledSource(target, label).also { spilled += it }
    }

    public companion object {
        /** Nested archives stay in memory up to this size, alone and together (§4.6). */
        public const val IN_MEMORY_BYTES: Long = 64L shl 20
        private const val BUF = 64 * 1024
    }
}
