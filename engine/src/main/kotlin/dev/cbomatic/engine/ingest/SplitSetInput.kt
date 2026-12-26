package dev.cbomatic.engine.ingest

import dev.cbomatic.api.Hashing
import dev.cbomatic.engine.runner.UsageException
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.SortedMap

/**
 * The pieces of an installed split set (§4.6, FR-1): `scan <folder>` (its `base.apk` and `split_*.apk`; other files
 * are ignored with a note) or `scan <file> <file> …` (every file named; which one is the base is decided later from
 * the manifests).
 */
public data class SplitSetInput(
    /** Every piece, sorted by file name. File names are unique: each becomes a container of the view. */
    val pieces: List<Path>,
    /** The folder name for `scan <folder>`, else the name of the first file given. */
    val displayName: String,
    /** File names in the folder that are not pieces, sorted. */
    val ignored: List<String> = emptyList(),
) {
    public val pieceNames: List<String> get() = pieces.map { it.fileName.toString() }

    public companion object {
        public const val BASE: String = "base.apk"
        private val SPLIT = Regex("^split_.+\\.apk$")

        /**
         * Null for a single file (APK, `.apks`, AAB). A folder must hold `base.apk`; several inputs must all be
         * readable files with distinct names. Errors are `CBM-E007` (missing) and `CBM-E016` (not one split set).
         */
        public fun resolve(inputs: List<Path>): SplitSetInput? {
            require(inputs.isNotEmpty()) { "no input" }
            val first = inputs.first()
            if (inputs.size == 1 && !Files.isDirectory(first)) return null
            return if (inputs.size == 1) folder(first) else files(inputs)
        }

        private fun folder(dir: Path): SplitSetInput {
            val name = dir.fileName?.toString().orEmpty()
            val files = try {
                Files.list(dir).use { s -> s.filter { Files.isRegularFile(it) }.toList() }
            } catch (_: IOException) {
                throw UsageException(IngestCodes.MISSING, name)
            }.sortedBy { it.fileName.toString() }
            val (pieces, other) = files.partition { f -> f.fileName.toString().let { it == BASE || SPLIT.matches(it) } }
            if (pieces.none { it.fileName.toString() == BASE }) throw UsageException(IngestCodes.SPLIT_SET, "$NO_BASE: the folder has no $BASE")
            pieces.firstOrNull { !Files.isReadable(it) }?.let { throw UsageException(IngestCodes.MISSING, it.fileName.toString()) }
            return SplitSetInput(pieces, name, other.map { it.fileName.toString() })
        }

        private fun files(inputs: List<Path>): SplitSetInput {
            inputs.firstOrNull { !Files.isRegularFile(it) || !Files.isReadable(it) }?.let { throw UsageException(IngestCodes.MISSING, it.fileName?.toString().orEmpty()) }
            val names = inputs.map { it.fileName.toString() }
            if (names.distinct().size != names.size) throw UsageException(IngestCodes.SPLIT_SET, "$DUPLICATE_NAME: two files have the same name")
            return SplitSetInput(inputs.sortedBy { it.fileName.toString() }, names.first())
        }

        /**
         * The input SHA-256 of a split set: the SHA-256 of `sha256sum` lines (`<hex>  <name>\n`, sorted by name) over
         * [pieceSha256], so any change to any piece changes it and the order of the arguments does not.
         */
        public fun setSha256(pieceSha256: SortedMap<String, String>): String =
            Hashing.sha256Hex(pieceSha256.entries.joinToString("") { (name, sha) -> "$sha  $name\n" }.toByteArray(Charsets.UTF_8))

        public const val NO_BASE: String = "SPLIT-NO-BASE"
        public const val DUPLICATE_NAME: String = "SPLIT-DUPLICATE-NAME"
    }
}
