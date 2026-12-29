package dev.cbomatic.cli

import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.Path
import java.time.LocalDateTime
import java.util.zip.CRC32
import java.util.zip.CheckedOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * `--bundle` (§8.1, cut item 9): `<appId>_<versionName>_cbom.zip` next to `READ-ME-FIRST.txt`, holding the files of
 * `submission/` at the zip root. Byte-identical for the same files: entries sorted by name, every entry STORED
 * (no compressor version can change the bytes), the same fixed DOS time 1980-01-01 00:00 written with
 * `setTimeLocal` (no extended-time field, no time zone), no folder entries, no comment.
 */
public object BundleZip {
    /** The fixed entry time: the earliest DOS date. */
    public val ENTRY_TIME: LocalDateTime = LocalDateTime.of(1980, 1, 1, 0, 0)
    public const val SUBMISSION: String = "submission"

    /** The zip name; unknown app id → the input base name, unknown version name → `unknown`; unsafe characters → `_`. */
    public fun fileName(appId: String?, versionName: String?, inputFileName: String, library: Boolean = false): String {
        if (library) return OutputFolder.libraryName(appId, versionName, inputFileName) + OutputFolder.BUNDLE_SUFFIX
        val id = appId?.takeIf { it.isNotBlank() } ?: inputFileName.substringBeforeLast('.').ifEmpty { inputFileName }
        val ver = versionName?.takeIf { it.isNotBlank() } ?: "unknown"
        return OutputFolder.clean("${id}_$ver") + OutputFolder.BUNDLE_SUFFIX
    }

    /**
     * Writes the zip of every regular file directly in [submissionDir], sorted by name, to the stream it is given; null
     * when there is no file. The files are copied in pieces: at the A.5 caps they are too large for the parent's heap.
     */
    public fun build(submissionDir: Path): ((OutputStream) -> Unit)? {
        if (!Files.isDirectory(submissionDir)) return null
        val files = Files.list(submissionDir).use { s -> s.filter { Files.isRegularFile(it) }.toList() }
            .map { it.fileName.toString() to it }
            .filter { !it.first.endsWith(".part") }
            .sortedBy { it.first }
        if (files.isEmpty()) return null
        return { out ->
            val zip = ZipOutputStream(out)
            for ((name, path) in files) {
                // A STORED entry needs its size and CRC before its data.
                val sum = CheckedOutputStream(OutputStream.nullOutputStream(), CRC32())
                val length = Files.copy(path, sum)
                val entry = ZipEntry(name).apply {
                    method = ZipEntry.STORED
                    size = length
                    compressedSize = length
                    crc = sum.checksum.value
                    setTimeLocal(ENTRY_TIME)
                }
                zip.putNextEntry(entry)
                Files.copy(path, zip)
                zip.closeEntry()
            }
            zip.finish()
        }
    }
}
