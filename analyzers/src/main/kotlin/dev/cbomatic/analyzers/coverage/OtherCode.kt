package dev.cbomatic.analyzers.coverage

import dev.cbomatic.analyzers.material.JsMaterial
import dev.cbomatic.analyzers.material.MaterialAnalyzer
import dev.cbomatic.analyzers.native.ElfReader
import dev.cbomatic.analyzers.native.NativeAnalyzer
import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.CodeEntry
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.boundedSize
import dev.cbomatic.api.maxUnpacked
import java.io.IOException

/**
 * Code that is in the file but not in the usual place (C19). The first bytes of every entry say what it is, whatever its
 * name; what no reader takes is named in a signal. The signals say what was seen, not that the code is ever used.
 */
internal object OtherCode {
    /** [code]: bytes of code that no reader takes; they count as code that was not analysed. */
    class Found(val code: List<CodeEntry>, val signals: List<CoverageSignal>)

    const val DEX_OTHER_NAME: String = "DEX-OTHER-NAME"
    const val DEX_IN_ARCHIVE: String = "DEX-IN-ARCHIVE"
    const val CLASSES_IN_ARCHIVE: String = "CLASSES-IN-ARCHIVE"
    const val NOT_LISTED: String = "ARCHIVE-NOT-LISTED"
    const val ELF_OTHER_NAME: String = "ELF-OTHER-NAME"
    const val JS_OTHER_FOLDER: String = "JS-OTHER-FOLDER"

    /** The bytes that tell a DEX file, an ELF file and a ZIP apart from other data. */
    const val HEAD_BYTES: Int = 8

    private const val EMPTY_ZIP = 22L
    private const val DEX_SUFFIX = ".dex"
    private const val CLASS_SUFFIX = ".class"

    /** Build files of an AAR that hold class files by design; `LIB-BUILD-FILES` names them. */
    private val BUILD_JARS = setOf("lint.jar", "api.jar")

    /** Names shown in a detail and the shown end of each, so that the outputs' cut at 512 characters never hits. */
    private const val SHOWN = 3
    private const val SHOWN_CHARS = 80
    private const val MAX_ENTRIES = 10

    /**
     * [head] gives the first [HEAD_BYTES] bytes of an entry, or fewer. [codePaths] are the files that coverage already
     * counts as the code of a framework.
     */
    fun scan(a: ArtifactView, codePaths: Set<String>, head: (EntryRef) -> ByteArray): Found {
        // A nested archive that is read as a container of its own (a library's classes.jar, libs/) is no other code.
        val containers = a.containers.toSet()
        val dex = mutableListOf<EntryRef>()
        val zips = mutableListOf<EntryRef>()
        val programs = mutableListOf<String>()
        val scripts = mutableListOf<String>()
        for (e in a.entries()) {
            if (e.size == 0L || e.path.endsWith("/") || e.path.endsWith(DEX_SUFFIX, ignoreCase = true)) continue
            if (e.container.isEmpty() && e.path in containers) continue
            // An AAB's files outside its modules (BUNDLE-METADATA: debug symbols, mappings) never reach a phone.
            if (a.kind == InputKind.AAB && e.container.isEmpty()) continue
            val start = head(e)
            // What the material analyzer reads as JavaScript; a bundle that another reader takes gets no second note.
            if (JsMaterial.isOtherJs(e.path) && MaterialAnalyzer.isMaterialFile(a.kind, e) && !JsMaterial.isHbc(start) && e.display !in codePaths) {
                scripts += e.display
            }
            when {
                isDex(start) -> dex += e
                isZip(start, e.size) -> zips += e
                ElfReader.isElf(start) && !NativeAnalyzer.isNativeLib(e.path) -> programs += e.display
            }
        }
        val signals = mutableListOf<CoverageSignal>()
        signal(
            DEX_OTHER_NAME, CoverageLevel.REDUCED, dex.map { it.display },
            "file(s) hold DEX code under another name. This code was not read, so the list can miss what it does. " +
                "Ask the vendor what these files are.",
        )?.let(signals::add)
        signal(ELF_OTHER_NAME, null, programs, "file(s) not named .so are native programs or libraries (ELF). They were not read.")
            ?.let(signals::add)
        signal(JS_OTHER_FOLDER, null, scripts, "JavaScript file(s) outside the usual folders were searched for libraries, keys and pins.")
            ?.let(signals::add)
        // Of a packed file only the list of names is read. [packedDex] carries the stated size of its DEX entries.
        val packedDex = mutableListOf<EntryRef>()
        val classes = mutableListOf<String>()
        val closed = mutableListOf<String>()
        for (e in zips) {
            val list = try {
                a.list(e) ?: continue
            } catch (_: IOException) {
                closed += e.display
                continue
            }
            if (!list.whole) closed += e.display
            val inside = list.entries.filter { it.name.endsWith(DEX_SUFFIX, ignoreCase = true) }
            if (inside.isNotEmpty()) {
                // Held to what the packed file can unpack to, twice over, so that no sum overflows.
                val most = maxUnpacked(maxUnpacked(e.compressedSize))
                packedDex += e.copy(size = inside.fold(0L) { sum, x -> sum + minOf(x.size, most - sum) })
            } else if (list.entries.any { it.name.endsWith(CLASS_SUFFIX, ignoreCase = true) }) {
                if (!(a.kind == InputKind.AAR && e.container.isEmpty() && e.path in BUILD_JARS)) classes += e.display
            }
        }
        signal(
            DEX_IN_ARCHIVE, CoverageLevel.REDUCED, packedDex.map { it.display },
            "packed file(s) hold DEX code. This code was not read, so the list can miss what it does. Ask the vendor what these files are.",
        )?.let(signals::add)
        val android = if (a.kind.isAndroidApp) " Android cannot run class files as they are." else ""
        signal(CLASSES_IN_ARCHIVE, null, classes, "packed file(s) hold Java class files, which were not read.$android")?.let(signals::add)
        signal(
            NOT_LISTED, CoverageLevel.REDUCED, closed,
            "packed file(s) could not be opened in full to see whether they hold code (damaged, or over a limit).",
        )?.let(signals::add)
        // [packedDex] sizes are bounded already; the size of a DEX file under another name is only stated.
        val sized = dex.map { it.copy(size = boundedSize(it.size, it.compressedSize)) } + packedDex
        return Found(FrameworkDetect.oncePerAbi(sized).map { CodeEntry(it.display, it.size) }, signals)
    }

    /** A local header, or an end record with more than itself behind it (an empty ZIP holds nothing). */
    private fun isZip(b: ByteArray, size: Long): Boolean {
        if (b.size < 4 || b[0] != 'P'.code.toByte() || b[1] != 'K'.code.toByte()) return false
        return (b[2] == 3.toByte() && b[3] == 4.toByte()) || (b[2] == 5.toByte() && b[3] == 6.toByte() && size > EMPTY_ZIP)
    }

    /** `dex\n`, three digits, NUL. */
    private fun isDex(b: ByteArray): Boolean =
        b.size >= HEAD_BYTES && String(b, 0, 4, Charsets.ISO_8859_1) == "dex\n" && (4..6).all { b[it].toInt().toChar() in '0'..'9' } &&
            b[7].toInt() == 0

    /** `<n> <what> File(s): <names>`, or null when there is none. */
    private fun signal(code: String, level: CoverageLevel?, names: List<String>, what: String): CoverageSignal? {
        if (names.isEmpty()) return null
        val all = names.sorted().distinct()
        val shown = all.take(SHOWN).joinToString(", ") { if (it.length <= SHOWN_CHARS) it else "\u2026" + it.takeLast(SHOWN_CHARS) }
        val more = if (all.size > SHOWN) " and ${all.size - SHOWN} more" else ""
        return CoverageSignal(code, "${all.size} $what File(s): $shown$more", level, all.take(MAX_ENTRIES))
    }
}
