package dev.cbomatic.cli

import dev.cbomatic.engine.runner.AtomicFileWriter
import dev.cbomatic.engine.runner.OutputWriteException
import dev.cbomatic.engine.runner.UsageException
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.util.Locale

/**
 * Output folder rules (§8.1): the default `./cbomatic-out/<appId>_<versionCode>_<yyyyMMdd>[_n]/` with the local date;
 * an explicit `-o DIR` that must not exist or be empty; `--force`, which deletes only files CBOMatic itself writes and
 * refuses a folder that holds anything else (`CBM-E006`). Fixed file names inside (scriptable).
 *
 * The app id and version code are known only after the scan, so the default folder is first a staging folder
 * `cbomatic-out/.cbomatic-run[-n]` and then renamed ([finishDefault]). The folder name is never output content.
 */
public class OutputFolder(private val ownedFiles: Set<String>) {
    /** The root of the default layout below the working directory. */
    public fun defaultRoot(cwd: Path): Path = cwd.resolve(DEFAULT_ROOT)

    /** A fresh staging folder name under [root] (not created). */
    public fun staging(root: Path): Path = firstFree(root, STAGING)

    /**
     * The final default folder name: `<appId>_<versionCode>_<yyyyMMdd>`, unknown app id → the input base name, unknown
     * version code → `0`, characters outside `[A-Za-z0-9._-]` → `_`, cut to 80 characters; an existing folder → `_2`, `_3`, …
     */
    public fun defaultName(appId: String?, versionCode: Long?, inputFileName: String, localDate: LocalDate): String {
        val id = appId?.takeIf { it.isNotBlank() } ?: inputFileName.substringBeforeLast('.').ifEmpty { inputFileName }
        return clean("${id}_${versionCode ?: 0}_${localDate.format(DateTimeFormatter.ofPattern("yyyyMMdd", Locale.ROOT))}")
    }

    /** [defaultName] of an AAR or JAR: `<name>[_<version>]_<yyyyMMdd>`. */
    public fun defaultLibraryName(name: String?, version: String?, inputFileName: String, localDate: LocalDate): String {
        val date = "_" + localDate.format(DateTimeFormatter.ofPattern("yyyyMMdd", Locale.ROOT))
        return libraryName(name, version, inputFileName, MAX_NAME - date.length) + date
    }

    /** Renames [staging] to [name] (or `name_2`, …) under the same root; returns the final folder. */
    public fun finishDefault(staging: Path, name: String, move: (Path, Path) -> Unit = { a, b -> Files.move(a, b, StandardCopyOption.ATOMIC_MOVE) }): Path {
        repeat(AtomicFileWriter.RETRIES + 1) { i ->
            val target = firstFree(staging.parent, name)
            try {
                move(staging, target)
                return target
            } catch (_: IOException) {
                if (i < AtomicFileWriter.RETRIES) Thread.sleep(AtomicFileWriter.PAUSE_MS)
            }
        }
        throw OutputWriteException(name)
    }

    /**
     * Checks an explicit `-o DIR` before the scan: it must not exist or be an empty folder; with [force] it may hold
     * only CBOMatic's own files, which are then deleted. Anything else is `CBM-E006`.
     */
    public fun prepareExplicit(dir: Path, force: Boolean) {
        if (!Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) return
        if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) e006("the output path exists and is not a folder")
        val entries = list(dir)
        if (entries.isEmpty()) return
        if (!force) e006("the output folder is not empty; --force overwrites CBOMatic's own files")
        val foreign = entries.firstOrNull { !isOwn(it) }
        if (foreign != null) e006("the output folder holds a file CBOMatic did not write: ${foreign.replace('/', dir.fileSystem.separator.single())}")
        try {
            entries.filter { it !in OWN_DIRS }.forEach { Files.deleteIfExists(resolve(dir, it)) }
            OWN_DIRS.forEach { d -> resolve(dir, d).takeIf { Files.isDirectory(it) }?.let { Files.deleteIfExists(it) } }
        } catch (_: IOException) {
            throw OutputWriteException("(--force)")
        }
    }

    /**
     * Deletes CBOMatic's own files below an explicit [dir] after a failed run, then its empty folders. Best effort: a
     * locked file and anything CBOMatic did not write stay. [prepareExplicit] left no own file from an earlier run.
     */
    public fun discard(dir: Path) {
        if (!Files.isDirectory(dir)) return
        val files = list(dir).filter { isOwn(it) }.map { resolve(dir, it) }.filter { Files.isRegularFile(it, LinkOption.NOFOLLOW_LINKS) }
        for (path in files + OWN_DIRS.map { resolve(dir, it) }) {
            try {
                Files.deleteIfExists(path)
            } catch (_: IOException) {
                // Locked, or a folder that still holds something: the exit code already reports the failure.
            }
        }
    }

    /**
     * Deletes [dir] if it is an empty folder: after `--force` removed the old files and the run then failed, no empty
     * folder stays behind. Never the working directory [cwd] or a folder above it, and no link.
     */
    public fun removeIfEmpty(dir: Path, cwd: Path) {
        if (cwd.toAbsolutePath().normalize().startsWith(dir.toAbsolutePath().normalize())) return
        if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) return
        try {
            Files.deleteIfExists(dir)
        } catch (_: IOException) {
            // Not empty (the normal case after a finished scan), or locked.
        }
    }

    /** True for a path (relative, `/`) CBOMatic writes: [ownedFiles], `internal/scan.log`, a bundle zip, their `.part` files. */
    public fun isOwn(relative: String): Boolean {
        val r = relative.removeSuffix(AtomicFileWriter.PART)
        return r in OWN_DIRS || r in ownedFiles || r == SCAN_LOG || ('/' !in r && r.endsWith(BUNDLE_SUFFIX))
    }

    /** Every file and folder below [dir] as `/`-separated relative paths, folders included, without following links. */
    private fun list(dir: Path): List<String> = Files.walk(dir).use { s ->
        s.filter { it != dir }.map { dir.relativize(it).joinToString("/") }.sorted().toList()
    }

    private fun resolve(dir: Path, relative: String): Path = relative.split('/').fold(dir) { p, part -> p.resolve(part) }

    private fun firstFree(root: Path, name: String): Path {
        var n = 1
        while (true) {
            val candidate = root.resolve(if (n == 1) name else "${name}_$n")
            if (!Files.exists(candidate, LinkOption.NOFOLLOW_LINKS)) return candidate
            n++
        }
    }

    public companion object {
        public const val DEFAULT_ROOT: String = "cbomatic-out"
        public const val STAGING: String = ".cbomatic-run"
        public const val SCAN_LOG: String = "internal/scan.log"
        public const val BUNDLE_SUFFIX: String = "_cbom.zip"
        public const val MAX_NAME: Int = 80
        private val OWN_DIRS = listOf("submission", "internal")
        private val unsafe = Regex("[^A-Za-z0-9._-]")

        /** `[A-Za-z0-9._-]` only, cut to [MAX_NAME] characters (§8.1). */
        public fun clean(name: String): String = unsafe.replace(name, "_").take(MAX_NAME)

        private val reserved = Regex("(?i)^(con|prn|aux|nul|com[0-9]|lpt[0-9])($|[._].*)")

        private val extension = Regex("(?i)\\.(jar|aar)$")

        /**
         * `<name>[_<version>]` of a library, sanitised and at most [max] characters; a missing version is left out, a long
         * name is cut before the version. A name taken from the file name loses `.jar` or `.aar`. A name that Windows keeps
         * for a device, or that would read as an option (`-rf`), gets `_` in front.
         */
        public fun libraryName(name: String?, version: String?, inputFileName: String, max: Int = MAX_NAME): String {
            val given = name?.takeIf { it.isNotBlank() && it != inputFileName }
            val id = given ?: inputFileName.replace(extension, "").ifEmpty { inputFileName }
            val suffix = version?.takeIf { it.isNotBlank() }?.let { clean("_$it").take(max / 2) }.orEmpty()
            val head = unsafe.replace(id, "_")
            val guarded = if (head.startsWith("-") || reserved.matches(head + suffix)) "_$head" else head
            return guarded.take(max - suffix.length) + suffix
        }

        private fun e006(detail: String): Nothing = throw UsageException(ErrorCatalogue.E006, detail)
    }
}
