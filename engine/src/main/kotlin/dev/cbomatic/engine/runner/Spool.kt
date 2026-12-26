package dev.cbomatic.engine.runner

import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.api.CodeMeanings
import dev.cbomatic.api.Hashing
import dev.cbomatic.api.WorkUnit
import java.io.IOException
import java.nio.file.AccessDeniedException
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ListSerializer

/** Outcome of one unit as written to the spool. */
@Serializable
public enum class UnitStatus { OK, FAILED, BUDGET_EXCEEDED }

/** One spool file: the result of one completed unit (A.5). */
@Serializable
public data class SpoolRecord(
    val schemaVersion: Int = 1,
    val analyzerId: String,
    val analyzerVersion: Int,
    val unitKey: String,
    val status: UnitStatus,
    val result: AnalyzerResult,
)

/** Retry rule for antivirus file locks: 5 retries 50 ms apart, then a `CBM-W002` warning (A.5, M0-04). */
public object FileRetry {
    private const val RETRIES = 5
    private const val PAUSE_MS = 50L
    public const val WARNING: String = "CBM-W002"

    /** The warning line for [locked] result files that could not be written or read. */
    public fun warning(locked: Int): String = CodeMeanings.line(WARNING, "$locked result file(s)")

    /** Runs [action]; on a lock-type error retries; returns false (caller warns) when all tries failed. */
    public fun attempt(action: () -> Unit): Boolean {
        repeat(RETRIES + 1) { i ->
            try {
                action()
                return true
            } catch (_: AccessDeniedException) {
                if (i < RETRIES) Thread.sleep(PAUSE_MS)
            } catch (_: NoSuchFileException) {
                if (i < RETRIES) Thread.sleep(PAUSE_MS)
            }
        }
        return false
    }
}

/** Writes `units.json` and one file per completed unit, atomically, up to a total size cap. Thread-safe. */
public class SpoolWriter(private val dir: Path, private val capBytes: Long) {
    private val seq = AtomicInteger()
    private val total = AtomicLong()
    private val lockFailures = AtomicInteger()

    init {
        Files.createDirectories(dir)
    }

    /** Number of writes that failed after all retries (each is a `CBM-W002`). */
    public val failedWrites: Int get() = lockFailures.get()

    /** True once the spool reached its size cap; the child then stops scheduling units. */
    public val capReached: Boolean get() = total.get() >= capBytes

    public fun writeUnits(units: List<WorkUnit>) {
        write(Spool.UNITS_FILE, EngineJson.json.encodeToString(ListSerializer(WorkUnit.serializer()), units).toByteArray(Charsets.UTF_8))
    }

    public fun writeResult(record: SpoolRecord) {
        val name = "%06d-%s-%s.json".format(seq.incrementAndGet(), record.analyzerId, Hashing.h16(record.unitKey).take(H12))
        val bytes = EngineJson.json.encodeToString(SpoolRecord.serializer(), record).toByteArray(Charsets.UTF_8)
        write(name, bytes)
        total.addAndGet(bytes.size.toLong())
    }

    /** `.part` with CREATE_NEW, closed without force(), then an atomic move (A.5, M0-04). */
    private fun write(name: String, bytes: ByteArray) {
        val part = dir.resolve("$name.part")
        Files.write(part, bytes, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)
        if (!FileRetry.attempt { Files.move(part, dir.resolve(name), StandardCopyOption.ATOMIC_MOVE) }) lockFailures.incrementAndGet()
    }

    private companion object {
        const val H12 = 12
    }
}

/** Reads a spool left by a child; never holds more than one file's text at a time. */
public class SpoolReader(private val dir: Path) {
    /** Files that could not be read or parsed (torn or locked); they are ignored. */
    public var skippedFiles: Int = 0
        private set

    /** Lock errors that survived all retries. */
    public var lockFailures: Int = 0
        private set

    /** The planned units, or null when the child died before writing them. */
    public fun units(): List<WorkUnit>? {
        val f = dir.resolve(Spool.UNITS_FILE)
        if (!Files.isRegularFile(f)) return null
        return readText(f)?.let { text ->
            try {
                EngineJson.json.decodeFromString(ListSerializer(WorkUnit.serializer()), text)
            } catch (_: SerializationException) {
                null
            } catch (_: IllegalArgumentException) {
                null
            }
        }
    }

    /** Decodes complete spool files one at a time in name order; stops when [consumer] returns false. */
    public fun forEachRecord(consumer: (SpoolRecord) -> Boolean) {
        if (!Files.isDirectory(dir)) return
        val names = Files.list(dir).use { s -> s.map { it.fileName.toString() }.filter { it.endsWith(".json") && it != Spool.UNITS_FILE }.sorted().toList() }
        for (name in names) {
            val text = readText(dir.resolve(name)) ?: continue
            val record = try {
                EngineJson.json.decodeFromString(SpoolRecord.serializer(), text)
            } catch (_: SerializationException) {
                null
            } catch (_: IllegalArgumentException) {
                null
            }
            if (record == null) {
                skippedFiles++
                continue
            }
            if (!consumer(record)) return
        }
    }

    private fun readText(f: Path): String? {
        var text: String? = null
        val ok = try {
            FileRetry.attempt { text = Files.readString(f, Charsets.UTF_8) }
        } catch (_: IOException) {
            skippedFiles++
            return null
        }
        if (!ok) {
            lockFailures++
            return null
        }
        return text
    }
}

/** Spool file names. */
public object Spool {
    public const val DIR: String = "spool"
    public const val UNITS_FILE: String = "units.json"
}
