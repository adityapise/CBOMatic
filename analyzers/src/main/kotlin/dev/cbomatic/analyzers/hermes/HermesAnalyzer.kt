package dev.cbomatic.analyzers.hermes

import dev.cbomatic.analyzers.coverage.FrameworkDetect
import dev.cbomatic.analyzers.material.JsMaterial
import dev.cbomatic.api.AnalysisContext
import dev.cbomatic.api.Analyzer
import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.FactKey
import dev.cbomatic.api.JsMarker
import dev.cbomatic.api.Platform
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.WorkUnit
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.CharBuffer

/**
 * Reads the Hermes bundles of an app or library, reports the calls into crypto-js, node-forge and jsencrypt (H07), and names
 * the bundles that cannot be read, or only in part (H08a). The bundle still counts as "not analysed": all other calls are left out.
 */
public class HermesAnalyzer internal constructor(
    private val libraryFiles: List<HbcLibraryFile>,
    private val questionSteps: Long,
) : Analyzer {
    public constructor() : this(HbcLibraryFile.bundled, HbcModules.ALL_QUESTION_STEPS)

    override val id: String = ID
    override val version: Int = 1
    override val platforms: Set<Platform> = setOf(Platform.ANDROID)
    override val requires: Set<FactKey<*>> = emptySet()
    override val produces: Set<FactKey<*>> = emptySet()

    override fun accepts(a: ArtifactView): Boolean = a.kind.isAndroidApp || a.kind.isLibrary

    /**
     * Of the React Native code files of coverage, those that start with the Hermes magic, and those whose name promises
     * code that the start does not fit: a `.hbc` file, and an `index.android.bundle` that is empty or cannot be
     * JavaScript text. 8 bytes of each are read.
     */
    override fun units(a: ArtifactView, ctx: AnalysisContext): List<WorkUnit> {
        val heads = HashMap<EntryRef, ByteArray?>()
        // A file that cannot be read is coverage's to name (COVERAGE-UNREAD).
        fun head(e: EntryRef): ByteArray? = heads.getOrPut(e) {
            try {
                a.open(e).use { it.readNBytes(FrameworkDetect.HERMES_MAGIC_BYTES) }
            } catch (_: IOException) {
                null
            }
        }
        return FrameworkDetect.reactNativeCode(a.entries(), ctx.knowledge.frameworks) { e -> head(e)?.let(JsMaterial::isHbc) == true }
            .filter { e -> head(e)?.let { isCandidate(e, it) } == true }
            .map { WorkUnit(id, it.display, listOf(it), maxOf(it.size, MIN_WEIGHT_BYTES)) }
    }

    private fun isCandidate(e: EntryRef, head: ByteArray): Boolean {
        if (JsMaterial.isHbc(head)) return true
        val name = e.path.substringAfterLast('/')
        if (name.endsWith(".hbc")) return true
        if (name != JS_BUNDLE || startsWith(head, RAM_BUNDLE)) return false
        return e.size == 0L || !isText(head, e.size <= head.size)
    }

    /** Whether [head] can start a JavaScript text in UTF-8. Without [whole] it may end inside a character. */
    private fun isText(head: ByteArray, whole: Boolean): Boolean {
        val bytes = if (startsWith(head, BOM)) head.copyOfRange(BOM.size, head.size) else head
        val text = CharBuffer.allocate(bytes.size)
        if (Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes), text, whole).isError) return false
        text.flip()
        return text.none { Character.isISOControl(it) && it !in SPACE_CONTROLS }
    }

    private fun startsWith(b: ByteArray, start: ByteArray): Boolean = b.size >= start.size && start.indices.all { b[it] == start[it] }

    override fun analyze(unit: WorkUnit, a: ArtifactView, ctx: AnalysisContext): AnalyzerResult {
        val e = unit.entries.single()
        val budget = ctx.budgets.materialBytesPerEntry
        var findings: List<RawFinding> = emptyList()
        val found = when {
            e.size > budget -> listOf(notRead("it is larger than the size limit", check = false))
            e.size == 0L -> listOf(notRead("it is empty", check = true))
            else -> {
                val bytes = a.bytes(e, budget)
                try {
                    check(bytes, ctx.knowledge.jsMarkers, e.display) { findings = it }
                } finally {
                    // The bundle may hold private key bytes: drop the copy as soon as it has been read.
                    bytes.fill(0)
                }
            }
        }
        val signals = found.map { CoverageSignal(it.code, it.detail, it.affects, listOf(e.display)) }
        return AnalyzerResult(findings, signals, emptyList())
    }

    private class Found(val code: String, val detail: String, val affects: CoverageLevel?)

    private fun reduced(code: String, detail: String) = Found(code, detail, CoverageLevel.REDUCED)

    /** Outputs print the detail and not the meaning of the code, so what to do is said here. */
    private fun notRead(reason: String, check: Boolean): Found =
        reduced(NOT_READ, "The code of a React Native bundle could not be checked: $reason.${advice(check)} $NOT_ANALYSED")

    private fun advice(check: Boolean): String = if (check) " Check the build." else ""

    private fun check(bytes: ByteArray, markers: List<JsMarker>, shown: String, report: (List<RawFinding>) -> Unit): List<Found> {
        val file = try {
            HbcFile.read(bytes)
        } catch (x: HbcException) {
            return listOf(notRead(reason(x.code, bytes), check = x.code != HbcError.UNSUPPORTED_VERSION))
        }
        var overFunction = 0
        var overFile = 0
        val candidates = HbcCandidates(HbcCallRules.WANTED)
        val modules = HbcModules.read(file, questionSteps = questionSteps, visitor = { facts ->
            candidates.see(facts)
            when (facts.error) {
                HbcFlowError.FUNCTION_LIMIT -> overFunction += facts.functions.size
                HbcFlowError.FILE_LIMIT -> overFile += facts.functions.size
                null -> Unit
            }
        })
        val total = file.functions.size
        val damaged = modules.disassembly.errors.count { it != null }
        val empty = file.functions.count { it.size == 0 }
        val noStart = file.functions[file.globalFunction].size == 0
        // The compiler empties only what can never run, so this many point to a changed file.
        val mostlyEmpty = empty * 2L > total
        val libraries = if (modules.error == null) HbcLibraries(file, modules, libraryFiles) else null
        val findings = libraries?.let { HbcCallRules(file, it, shown).run(candidates.found, candidates.bare, candidates.isBareLeft) }.orEmpty()
        val parts = partlyReadParts(total, damaged, overFunction, overFile,
            candidates.left.takeIf { libraries?.files?.isNotEmpty() == true } ?: 0, noStart, empty.takeIf { mostlyEmpty } ?: 0)
        return buildList {
            if (parts.isNotEmpty()) add(reduced(PARTLY_READ, partlyReadDetail(parts, damaged > 0 || noStart || mostlyEmpty)))
            modules.error?.let {
                add(reduced(MODULES_UNKNOWN, "It is not known which library each part of a $BUNDLE_NAME belongs to: ${reason(it)}."))
            }
            // At the limit it is not known which calls are missing: none is reported.
            if (modules.charge(0)) report(findings)
            if (libraries != null) addAll(libraryNotes(file, modules, libraries, markers))
            if (!file.hashMatches()) {
                val detail = "A $BUNDLE_NAME does not match its own checksum; it may have been changed after it was built."
                add(Found(HASH_MISMATCH, "$detail${advice(true)}", null))
            }
        }
    }

    /** What will be missing from the findings. A known gap in the list lowers the level (H08b). */
    private fun libraryNotes(file: HbcFile, modules: HbcModules, libraries: HbcLibraries, markers: List<JsMarker>): List<Found> = buildList {
        val names = libraryFiles.map { it.library }.toSet()
        for (library in libraries.unknownCopies(file, markers.filter { it.library in names }.associate { it.library to it.strings })) {
            val versions = HbcLibraryFile.versions(library)
            val detail = "$library is in this React Native bundle, but this build of it is not one CBOMatic knows, so its calls are not in this list. " +
                "Known: versions $versions, built with the ${HbcLibraryFile.PRESET}."
            add(reduced(NOT_FOLLOWED, detail))
        }
        if (libraries.isOverLimit || !modules.charge(0)) {
            for (library in libraries.files.values.filter { it.names != null }.map { it.library }.toSortedSet()) {
                val detail = "$library is in this React Native bundle, but following its calls takes more work than the limit allows. " +
                    "Its calls are not in this list."
                add(reduced(NOT_FOLLOWED, detail))
            }
            return@buildList
        }
        for ((library, count) in libraries.notFollowed) {
            val uses = if (count == 1) "1 use" else "$count uses"
            val detail = "$uses of $library in the React Native code could not be followed. Algorithms used there can be missing from this list."
            add(reduced(NOT_FOLLOWED, detail))
        }
    }

    private fun reason(e: HbcError, bytes: ByteArray): String = when (e) {
        HbcError.NOT_HERMES -> "it does not start like Hermes bytecode; it may be encrypted, damaged or another format"
        HbcError.DELTA_FORM -> "it is in the delta form for updates, which cannot be run as it is"
        HbcError.UNSUPPORTED_VERSION -> {
            val version = ByteBuffer.wrap(bytes, FrameworkDetect.HERMES_MAGIC_BYTES, Int.SIZE_BYTES).order(ByteOrder.LITTLE_ENDIAN).int
            "its bytecode version is ${version.toUInt()}; this tool reads 96, 98 and 99"
        }
        HbcError.TRUNCATED -> "it is cut off"
        HbcError.SECTION_OUT_OF_RANGE, HbcError.STRING_OUT_OF_RANGE, HbcError.FUNCTION_OUT_OF_RANGE -> "its tables are damaged"
    }

    private fun reason(e: HbcOriginReason): String = when (e) {
        HbcOriginReason.UNKNOWN_SCOPE -> "its start function could not be read"
        HbcOriginReason.UNKNOWN_MODULE -> "they are defined in a way that cannot be followed"
        HbcOriginReason.LIMIT -> "the work needed is over the limit"
        else -> "they could not be worked out"
    }

    public companion object {
        /** A count of 0 and [noStart] false are no part; [mostlyEmpty] is the number of empty functions if most are. */
        internal fun partlyReadParts(total: Int, damaged: Int, overFunction: Int, overFile: Int, left: Int, noStart: Boolean, mostlyEmpty: Int): List<String> =
            buildList {
                if (damaged > 0) add("$damaged of $total functions have damaged or unknown code")
                if (overFunction > 0) add("$overFunction function(s) are over the limit for one function")
                if (overFile > 0) add("$overFile function(s) were left out at the limit for one file")
                if (left > 0) add("$left calls that may go to a crypto library were left out")
                if (noStart) add("its start function is empty")
                if (mostlyEmpty > 0) add("$mostlyEmpty of $total functions are empty")
            }

        /** The longest sentence about a bundle: it must stay below the length cap of the outputs (512 characters). */
        internal fun partlyReadDetail(parts: List<String>, check: Boolean): String {
            val detail = "The code of a $BUNDLE_NAME could be checked only in part: ${parts.joinToString("; ")}."
            return "$detail${if (check) " Check the build." else ""} $NOT_ANALYSED"
        }

        public const val ID: String = "hermes"
        public const val NOT_READ: String = "HERMES-NOT-READ"
        public const val PARTLY_READ: String = "HERMES-PARTLY-READ"
        public const val MODULES_UNKNOWN: String = "HERMES-MODULES-UNKNOWN"
        public const val NOT_FOLLOWED: String = "HERMES-NOT-FOLLOWED"
        public const val HASH_MISMATCH: String = "HERMES-HASH-MISMATCH"

        /**
         * The least a bundle weighs for the memory semaphore, which reserves weight × 8 of the heap: 1.25 GiB, so two
         * bundles never run at the same time in the default 2 GB heap. From a 2.5 GiB heap on they can: with 3 GB, which
         * the out-of-memory hint recommends, two bundles do run together. The file size alone says too little: reading a small
         * hostile file can need far more memory than its size suggests.
         */
        public const val MIN_WEIGHT_BYTES: Long = 160L shl 20

        private const val NOT_ANALYSED = "Of the calls in React Native code only those into crypto-js, node-forge and jsencrypt are analysed."
        private const val BUNDLE_NAME = "React Native bundle (Hermes)"
        private const val JS_BUNDLE = "index.android.bundle"
        private const val SPACE_CONTROLS = "\t\n\u000B\u000C\r"
        private val BOM = byteArrayOf(0xef.toByte(), 0xbb.toByte(), 0xbf.toByte())

        /** The indexed RAM bundle of React Native starts with 0xFB0BD1E5, little endian. */
        private val RAM_BUNDLE = byteArrayOf(0xe5.toByte(), 0xd1.toByte(), 0x0b, 0xfb.toByte())
    }
}
