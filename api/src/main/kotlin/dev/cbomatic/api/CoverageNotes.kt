package dev.cbomatic.api

/** Fixed sentences of the report's coverage section and the coverage texts every writer uses (§5.7). */
public object CoverageNotes {
    /**
     * The [max] signals to show where not all fit: the ones that lower coverage most are chosen first, so a note never
     * pushes out a stronger signal (C14). The order of [signals] is kept.
     */
    public fun strongest(signals: List<CoverageSignal>, max: Int): List<CoverageSignal> {
        // C17: a possibly weak RSA key that no asset shows must not be cut off.
        val first = signals.indices.filter { signals[it].code == RSA_SIZE_MAY_BE_WEAK }.take(minOf(FIRST_RSA, max))
        val rest = signals.indices.filterNot { it in first }.sortedByDescending { signals[it].affects?.ordinal ?: -1 }
        val top = (first + rest.take(max - first.size)).toSet()
        return signals.filterIndexed { i, _ -> i in top }
    }

    /** A possibly weak RSA size first, the rest in the order given: a library's lists say it first. */
    public fun rsaFirst(signals: List<CoverageSignal>): List<CoverageSignal> = signals.sortedBy { it.code != RSA_SIZE_MAY_BE_WEAK }

    /** Start of the codes of the notes about React Native bytecode. */
    public const val HERMES: String = "HERMES-"

    /** C17 note codes: a method sets more than one key size or curve, or one that cannot be read. */
    public const val KEY_SIZE_NOT_CERTAIN: String = "KEY-SIZE-NOT-CERTAIN"

    /** As [KEY_SIZE_NOT_CERTAIN], for RSA where a size below 2048 is possible and no asset shows a size. */
    public const val RSA_SIZE_MAY_BE_WEAK: String = "RSA-SIZE-MAY-BE-WEAK"
    private const val FIRST_RSA = 5

    /** Both C17 note codes. */
    public val KEY_SIZE_CODES: List<String> = listOf(KEY_SIZE_NOT_CERTAIN, RSA_SIZE_MAY_BE_WEAK)

    /** What the coverage texts call the main code of the input (`CoverageEvidence.codeAnalysed`): the only place with this word. */
    public const val CODE_WORD: String = "DEX"

    /** §5.1.2: what v0.1 constant tracking (rows 1–2) cannot resolve. */
    public const val CONSTANT_TRACKING: String =
        "Algorithm names, key sizes and other arguments are resolved from constants in the same method and from " +
            "static fields. Wrapper methods that take the algorithm as a parameter, getters, enums and R8-outlined " +
            "code may leave values runtime-determined."

    /** §5.1.7 "Not covered", stated in every coverage section. */
    public const val NOT_COVERED: String =
        "Not covered: reflection, string encryption, runtime-built names, WebView JavaScript call sites, Dart code, and " +
            "JavaScript call sites, except $REACT_NATIVE_KNOWN_CALLS in Hermes bytecode (of the rest only strings are scanned)."

    /** §5.7: other `.so` files are outside the code-bytes share; stated in every coverage section. */
    public const val OTHER_NATIVE: String =
        "Native libraries (.so) other than framework code are not counted in the code-bytes share; only their strings are scanned."

    /** Added when suspected encrypted code (`ENCRYPTED-CODE-SUSPECTED`) entered the share. */
    public const val ENCRYPTED_CODE: String = "Suspected encrypted code in assets/ or res/raw/ is not analysed."

    /** Detail of `FRAMEWORK-FLUTTER`: plugin DEX is analysed (§5.7). */
    public const val FLUTTER_PLUGIN_DEX: String = "Flutter plugin $CODE_WORD is analysed."

    /** §5.7 report header with `--artefact-role shipped` and a protector. */
    public const val PROTECTED_HEADER: String = "Input type: protected production build — CBOM is a lower bound"

    /** §5.8 coverage text with `--subject-packages`. */
    public const val SDK_IN_HOST: String = "SDK scanned inside a host app; code paths the host does not include are not analysed."

    /** Said once in the report and the READ-ME of a library (A03a). */
    public const val LIBRARY_NOT_CHECKED: String =
        "Signature, permissions and network settings belong to the app that uses this library and were not checked. " +
            "Libraries it needs but does not contain were not checked."

    /** First line of every bank file of a library (A03b). */
    public const val LIBRARY_SCANNED: String =
        "Scanned: a library (AAR or JAR), not a whole app. The app that uses it needs its own CBOM."

    /** What a platform default is for a library: nobody can say from the library file (A03b). */
    public const val LIBRARY_PLATFORM_DEFAULT: String = "depends on the device and on the app that uses this library"

    /** Signal of a library whose cryptography code chooses algorithms at run time; those calls are not listed. */
    public const val RUNTIME_CALLS_NOT_LISTED: String = "LIB-RUNTIME-CALLS-NOT-LISTED"

    private const val APP_SOURCES = "$CODE_WORD, native strings, NSC, signing and files"
    private const val LIBRARY_SOURCES = "class files, native strings and files"

    private const val PERCENT = 100L
    private const val FULL_SHARE_BP = 10_000L

    /** The not-analysed line for a framework's code. */
    public fun frameworkNotAnalysed(f: Framework): String {
        val rest = if (f.exception.isEmpty()) "; only its" else "${f.exception}; for the rest only its"
        return "${f.notAnalysed} (${f.display}) is not analysed$rest strings are scanned."
    }

    /** The §5.7 cross-platform text (stdout line, READ-ME-FIRST.txt, `CBM-W003`, Quickstart). */
    public fun crossPlatform(f: Framework, library: Boolean = false): String =
        "${f.display} ${if (library) "library" else "app"}: ${f.limit} The CBOM lists what " +
            "${f.seen}${if (library) LIBRARY_SOURCES else APP_SOURCES} show. Exit 5 (coverage too low) is the default for MINIMAL coverage; use `--fail-on-coverage none` in CI once you " +
            "have read the coverage section."

    /** A.15 basis points: `floor(analysed * 10000 / total)`; 100.00 when there is no code (`NO-CODE`), 0 for `NO-CODE-FOUND`. */
    public fun basisPoints(analysed: Long, total: Long): Long = if (total <= 0) FULL_SHARE_BP else analysed * FULL_SHARE_BP / total

    /** The share of [c], with the `NO-CODE-FOUND` case as 0. */
    public fun basisPoints(c: Coverage): Long =
        if (c.codeBytesTotal <= 0 && c.signals.any { it.code == NO_CODE_FOUND }) 0 else basisPoints(c.codeBytesAnalysed, c.codeBytesTotal)

    /** `"%d.%02d"` of A.15 (`9740` → `97.40`), integer arithmetic only. */
    public fun share(bp: Long): String = "${bp / PERCENT}.${(bp % PERCENT).toString().padStart(2, '0')}"

    /** §5.7 empty groups: never an empty table. [group] is the writer's group name (`Algorithms`). */
    public fun emptyGroup(group: String, c: Coverage): String =
        "No $group found in analysed code (coverage: ${c.level}, ${share(basisPoints(c))}% of code bytes)."

    /** §5.7 protected-input guidance, added to the coverage text when a protector is named. */
    public fun protectedGuidance(protector: String): String =
        "Ask the vendor for the same release built without $protector (docs/which-file.md)"

    /** Named protectors of [c] (`PROTECTOR-NAMED:<name>` signals), sorted. */
    public fun protectorNames(c: Coverage): List<String> =
        c.signals.map { it.code }.filter { it.startsWith(PROTECTOR_NAMED) }.map { it.removePrefix(PROTECTOR_NAMED) }.sorted().distinct()

    /** Frameworks of [c] (`FRAMEWORK-*` signals), in enum order. */
    public fun frameworks(c: Coverage): List<Framework> = Framework.entries.filter { f -> c.signals.any { it.code == f.signal } }

    /**
     * `CBM-W003` lines when coverage is not FULL (§9.2): the cross-platform text per framework, else the coverage-box
     * line. Empty for FULL.
     */
    public fun w003(c: Coverage): List<String> {
        if (c.level == CoverageLevel.FULL) return emptyList()
        val fw = frameworks(c)
        if (fw.isNotEmpty()) return fw.map { CodeMeanings.line(W003, crossPlatform(it)) }
        val guidance = protectorNames(c).joinToString("") { " ${protectedGuidance(it)}." }
        return listOf(CodeMeanings.line(W003, "coverage ${c.level}, ${share(basisPoints(c))}% of code bytes analysed") + guidance)
    }

    /** Warning code of "coverage not FULL". */
    public const val W003: String = "CBM-W003"

    /** A.15 signal codes the writers look for. */
    public const val NO_CODE_FOUND: String = "NO-CODE-FOUND"
    public const val PROTECTOR_NAMED: String = "PROTECTOR-NAMED:"
}
