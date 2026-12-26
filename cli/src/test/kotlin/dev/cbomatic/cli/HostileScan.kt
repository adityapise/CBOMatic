package dev.cbomatic.cli

import dev.cbomatic.engine.child.ChildMain
import dev.cbomatic.engine.runner.ChildLauncher
import dev.cbomatic.outputs.DefaultOutputSuite
import java.nio.file.Files
import java.nio.file.Path
import kotlin.system.exitProcess
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * One scan in a closed-off folder: `<root>/in/<file>`, `<root>/work` (working directory, output in `work/out`) and
 * `<root>/temp` (`--temp-dir`). [root] lies several folders below the test's own temp folder, so a file written through
 * a `../` name would still be seen by [assertNothingElseWritten].
 */
class HostileScan(private val sandbox: Path, rootName: String = "root") {
    val root: Path = Files.createDirectories(sandbox.resolve("a").resolve("b").resolve("c").resolve(rootName))
    val work: Path = Files.createDirectories(root.resolve("work"))
    val temp: Path = Files.createDirectories(root.resolve("temp"))
    val out: Path = work.resolve(OUT)
    private lateinit var input: Path

    fun run(bytes: ByteArray, fileName: String, options: List<String> = emptyList(), launcher: ChildLauncher = LISTING): Pair<Int, CliFx.Recorded> {
        input = Files.write(Files.createDirectories(root.resolve("in")).resolve(fileName), bytes)
        return CliFx.real(work, "scan", input.toString(), "-o", OUT, "--temp-dir", temp.toString(), *options.toTypedArray(), launcher = launcher)
    }

    fun text(relative: String): String = Files.readString(out.resolve(relative))

    /** The lines `scan.log` holds after [prefix]. */
    fun logged(prefix: String): List<String> = text(OutputFolder.SCAN_LOG).lines().filter { it.startsWith(prefix) }.map { it.removePrefix(prefix) }

    /** Every output file and the log, by relative path. */
    fun outputs(): Map<String, String> = files(out).associateWith { text(it) }

    /**
     * NFR-3: nothing outside the private temp dir and the output folder. The temp dir is empty again, the output folder
     * holds only known names, and the whole sandbox holds nothing else. The child listed its temp files before they
     * were deleted: all have names CBOMatic chose, none an entry name.
     */
    fun assertNothingElseWritten() {
        assertEquals(emptyList(), files(temp), "left in the temp dir")
        val expected = if (Files.isDirectory(out)) files(out) else emptyList()
        val folder = OutputFolder(DefaultOutputSuite().ownedFiles.toSet())
        assertEquals(emptyList(), expected.filterNot { folder.isOwn(it) }, "unknown output files")
        val rootName = sandbox.relativize(root).joinToString("/")
        val allowed = expected.map { "$rootName/work/$OUT/$it" } + "$rootName/in/${input.fileName}"
        assertEquals(allowed.sorted(), files(sandbox), "files outside the temp and output folders")
        if (Files.exists(out.resolve(OutputFolder.SCAN_LOG))) {
            val bad = logged(TempListingChild.PREFIX).filterNot { name -> TEMP_FILES.any { it.matches(name) } }
            assertEquals(emptyList(), bad, "temp files with unexpected names")
        }
    }

    companion object {
        private const val OUT = "out"
        val LISTING = childMain(TempListingChild::class.java)
        val DYING = childMain(DyingChild::class.java)

        /** A.5: job, arguments, result, spool files; nested archives under their content hash (§4.6). */
        private val TEMP_FILES = listOf(
            Regex("job\\.json|child\\.args|child-result\\.json|spool/units\\.json"),
            Regex("spool/[0-9]{6}-[a-z-]+-[0-9a-f]{12}\\.json"),
            Regex("nested/[0-9a-f]{64}\\.zip"),
        )

        /** Regular files below [dir] as `/`-separated relative paths, sorted. */
        fun files(dir: Path): List<String> = Files.walk(dir).use { s ->
            s.filter { Files.isRegularFile(it) }.map { dir.relativize(it).joinToString("/") }.sorted().toList()
        }
    }
}

/** The normal child, which then lists its temp files on stderr (they reach `scan.log`) before the parent deletes them. */
object TempListingChild {
    const val PREFIX = "tempfile "

    @JvmStatic
    fun main(args: Array<String>) {
        val job = Path.of(args.single())
        val code = ChildMain.run(job)
        HostileScan.files(job.parent).forEach { System.err.println(PREFIX + it) }
        System.err.flush()
        exitProcess(code)
    }
}

/** The normal child, which then dies: the parent finds a complete spool and has to write the outputs itself (§4.4). */
object DyingChild {
    @JvmStatic
    fun main(args: Array<String>) {
        val job = Path.of(args.single())
        ChildMain.run(job)
        val spool = job.resolveSibling("spool")
        val bytes = HostileScan.files(spool).sumOf { Files.size(spool.resolve(it)) }
        System.err.println("$PREFIX$bytes")
        System.err.flush()
        exitProcess(1)
    }

    const val PREFIX = "spool bytes "
}

/** The parts of `summary.json` the hostile tests compare. */
class SummaryView(private val s: JsonObject) {
    val level: String = s.getValue("coverage").jsonObject.getValue("level").jsonPrimitive.content
    val exitCode: Int = s.getValue("exit").jsonObject.getValue("code").jsonPrimitive.content.toInt()
    val exitReasons: List<String> = s.getValue("exit").jsonObject.getValue("reasons").jsonArray.map { it.jsonPrimitive.content }
    val codeBytesShare: String = s.getValue("coverage").jsonObject.getValue("codeBytesShare").jsonPrimitive.content
    val warnings: Set<String> = s.getValue("warnings").jsonArray.map { it.jsonObject.getValue("code").jsonPrimitive.content }.toSet()

    /** Codes of the signals that lower the level. */
    val signals: Set<String> = s.getValue("coverage").jsonObject.getValue("signals").jsonArray.map { it.jsonObject }
        .filter { it.getValue("affects").jsonPrimitive.content in setOf("REDUCED", "MINIMAL") }.map { it.getValue("code").jsonPrimitive.content }.toSet()

    /** `<code> <status> <files>`. */
    val diagnostics: Set<String> = s.getValue("diagnostics").jsonArray.map { it.jsonObject }.map { d ->
        val files = d.getValue("affectedFiles").jsonArray.joinToString(",") { it.jsonPrimitive.content }
        "${d.getValue("code").jsonPrimitive.content} ${d.getValue("status").jsonPrimitive.content} $files".trim()
    }.toSet()

    companion object {
        fun read(file: Path): SummaryView = SummaryView(Json.parseToJsonElement(Files.readString(file)).jsonObject)
    }
}

/** Fails with every difference at once, so one run shows all there is to see. */
fun assertAllEqual(name: String, vararg pairs: Triple<String, Any?, Any?>) {
    val wrong = pairs.filter { it.second != it.third }.map { "${it.first}: expected ${it.second}, was ${it.third}" }
    assertTrue(wrong.isEmpty(), wrong.joinToString("\n", "$name\n"))
}
