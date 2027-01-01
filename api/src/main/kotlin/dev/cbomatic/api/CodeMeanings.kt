package dev.cbomatic.api

import java.util.SortedMap

/** What a code means in plain English, and what the user can do about it (one or more sentences; null when nothing helps). */
public data class CodeMeaning(val meaning: String, val whatToDo: String? = null) {
    /** The meaning as a sentence, followed by what to do. */
    public val text: String get() = if (whatToDo == null) "$meaning." else "$meaning. $whatToDo"
}

/**
 * The tables of meanings (§4.5, owner 22 Dec 2026): every exit code, every `CBM-E` / `CBM-W` code, and in [other] the
 * diagnostic codes without that prefix. No output shows
 * a code without the text from here, so every place that prints a code builds its text with [line], [labelled] or [RunExit].
 */
public object CodeMeanings {
    private class Exit(val label: String, val explanation: String, val whatToDo: String?)

    private val exits: SortedMap<Int, Exit> = sortedMapOf(
        0 to Exit("OK", "the scan finished and no check failed", null),
        1 to Exit("findings at or above your --fail-on level", "the scan finished and found problems you asked to stop on", "See the findings in the report."),
        2 to Exit("wrong input or option", "the scan did not start", "Read the message on the screen, correct it and run again."),
        3 to Exit("internal error", "the tool stopped before the results were complete", "Run again; if it happens again, please report it."),
        4 to Exit("partial scan", "some parts of the app were not scanned, so results are missing", "See Coverage for the parts and the reason."),
        5 to Exit("coverage too low", "the scanner could read too little of the app's code to trust the result", "Results are incomplete; see Coverage."),
    )

    /** Every exit code of `cbomatic scan`. */
    public val exitCodes: List<Int> = exits.keys.toList()

    /** Every `CBM-E` and `CBM-W` code (§9.2) with its meaning. */
    public val codes: SortedMap<String, CodeMeaning> = sortedMapOf(
        "CBM-E000" to CodeMeaning("something went wrong inside the tool", "Please report it with internal/scan.log (it contains no app content)."),
        "CBM-E001" to CodeMeaning("iOS apps are not supported", "Pass an Android APK, .apks set or AAB."),
        "CBM-E002" to CodeMeaning(
            "this library cannot be scanned",
            "Check the AAR or JAR, or scan your SDK inside a host app with --subject-packages (docs/sdk-in-host.md).",
        ),
        "CBM-E003" to CodeMeaning("XAPK files cannot be scanned directly", "Unzip and pass the APKs or the .apks set."),
        "CBM-E004" to CodeMeaning("the app file is encrypted", "Pass the unencrypted build."),
        "CBM-E005" to CodeMeaning(
            "the file is damaged or built in a way that Android would refuse to install",
            "Check the build; --force-anomalous scans it anyway.",
        ),
        "CBM-E006" to CodeMeaning("the output folder cannot be used", "Use a new folder."),
        "CBM-E007" to CodeMeaning("the input file is missing or cannot be read", "Check the file name and the folder."),
        "CBM-E008" to CodeMeaning("the file is not an Android app or library", "Pass an APK, .apks set, AAB, AAR or JAR."),
        "CBM-E009" to CodeMeaning("the supplement file has a mistake", "Correct the file and run again."),
        "CBM-E010" to CodeMeaning(
            "an output file could not be written (often antivirus or OneDrive holding it)",
            "Close programs using the folder and run again, or write to a local folder outside OneDrive.",
        ),
        "CBM-E011" to CodeMeaning("the rule pack has a mistake", "Correct the pack, or leave out --policy to use the built-in one."),
        "CBM-E012" to CodeMeaning("an option or its value is not valid", "See cbomatic scan --help."),
        "CBM-E013" to CodeMeaning("the folder for temporary files cannot be created or protected", "Use --temp-dir with a local folder you own."),
        "CBM-E014" to CodeMeaning("this is not a JSON file, or it cannot be read", "Pass a CBOM file such as cbom.cdx.json."),
        "CBM-E015" to CodeMeaning("the rule pack has no rule with this ID", "Run cbomatic policy list to see the IDs."),
        "CBM-E016" to CodeMeaning(
            "these APK files are not one installed app (one base APK; same package, versionCode and signer)",
            "Pass base.apk and the split_*.apk files pulled together from one device.",
        ),
        "CBM-W001" to CodeMeaning("this is a debug build; SBI expects a release build", "Scan the release build."),
        "CBM-W002" to CodeMeaning("a temporary file was removed or locked (likely antivirus)", "Exclude the temp folder from antivirus checks, or use --temp-dir."),
        "CBM-W003" to CodeMeaning("not all of the app's code could be read, so this list is a lower bound", "See the Coverage section."),
        "CBM-W004" to CodeMeaning("this file is only one part of a split app", "Pass the .apks set, the AAB, or the base APK together with its split APKs."),
        "CBM-W005" to CodeMeaning("the tool's built-in data is out of date", "Update the tool."),
        "CBM-W006" to CodeMeaning("an entry in your supplement file matches nothing in this scan", "Check its bomRef; READ-ME-FIRST.txt lists it."),
        "CBM-W007" to CodeMeaning("parts of the split app are missing from the .apks set or split set", "Pass the complete .apks set, or every split APK of the installed app."),
        "CBM-W008" to CodeMeaning("Android would refuse this file; it was scanned because of --force-anomalous", "Check the build."),
        "CBM-W009" to CodeMeaning("a custom rule pack was used, so results are not comparable with the default pack"),
        "CBM-W010" to CodeMeaning("partial scan, so some results are missing", "See the Coverage section."),
        "CBM-W011" to CodeMeaning(
            "the CBOM and reports are complete, but another file could not be written",
            "Close programs using the folder and run again if you need the file.",
        ),
        "CBM-W012" to CodeMeaning("an option for app scans was ignored for this library", "Remove it for AAR and JAR files."),
    )

    private const val BY_HAND = "The vendor should check that file by hand."
    private const val CHECK_BUILD = "Check the build."
    private const val REPORT_IT = "Please report it."

    /**
     * The codes without a `CBM-` prefix that a diagnostic can carry (C14). A second table: the `CBM-` list and its
     * documents stay as they are. `ErrorCatalogueTest` checks that no source has such a code without a line here.
     */
    public val other: SortedMap<String, CodeMeaning> = sortedMapOf(
        // class files of a library (AAR, JAR)
        "D8-RUN-LIMIT" to CodeMeaning("a jar needed too many conversion runs, so part of its classes was not scanned", BY_HAND),
        "D8-BYTE-LIMIT" to CodeMeaning("a jar took too much conversion work, so part of its classes was not scanned", BY_HAND),
        "D8-OUT-OF-MEMORY" to CodeMeaning("there was not enough memory to convert a jar", "Set CBOMATIC_HEAP to more, for example 4g."),
        "D8-CLASS-BYTE-CAP" to CodeMeaning("a jar has more class bytes than the limit; the classes after it were not scanned", BY_HAND),
        "D8-CLASS-UNREADABLE" to CodeMeaning("class files are damaged in the archive and were not scanned", CHECK_BUILD),
        "D8-OUTPUT-UNREADABLE" to CodeMeaning("the converted code of a jar could not be read", REPORT_IT),
        "D8-NOT-A-CLASS" to CodeMeaning("files named .class are not whole class files and were not scanned", CHECK_BUILD),
        "D8-NAME-MISMATCH" to CodeMeaning("class files hold a class with another name than the file and were not scanned", CHECK_BUILD),
        "D8-DUPLICATE-CLASS" to CodeMeaning("a class is in the library twice; only the first copy was scanned", CHECK_BUILD),
        "D8-TOO-NEW" to CodeMeaning("class files are for a newer Java than the tool reads and were not scanned", "Build for Java 21 or older."),
        "D8-REJECTED" to CodeMeaning("the converter refused class files, so they were not scanned", CHECK_BUILD),
        "D8-NOT-CONVERTED" to CodeMeaning("classes were left out after a jar's conversion stopped", BY_HAND),
        "D8-WARNINGS" to CodeMeaning("the class converter warned about some classes"),
        "LIB-MANIFEST-UNREADABLE" to CodeMeaning("the library's manifest could not be read", CHECK_BUILD),
        "LIB-VALUES-UNREADABLE" to CodeMeaning("a resource file of the library could not be read for keys", BY_HAND),
        "LIB-CRYPTO-PROVIDER" to CodeMeaning("the library implements cryptography itself, and the algorithms it offers are not listed"),
        "LIB-RUNTIME-CALLS-NOT-LISTED" to CodeMeaning("crypto calls inside cryptography code whose algorithm is chosen at run time are not listed"),
        "LIB-JAR-SIGNATURE" to CodeMeaning("the JAR is signed, and its signature was not checked"),
        "LIB-OWN-LIBRARY" to CodeMeaning("the whole file is a known library"),
        "LIB-EMPTY-CLASSES-JAR" to CodeMeaning("classes.jar holds no classes"),
        // keys and certificates in files
        "MATERIAL-TOO-MANY" to CodeMeaning("the file holds more keys, certificates or similar entries than the limit; some may not be listed", BY_HAND),
        "MATERIAL-TOO-LARGE" to CodeMeaning("a key in the file is larger than the limit and was not listed", BY_HAND),
        "CERT-TOO-MANY" to CodeMeaning("the file holds more certificates than the limit; the rest were not listed", BY_HAND),
        "CERT-TOO-LARGE" to CodeMeaning("a certificate in the file is larger than the limit and was not listed", BY_HAND),
        "CERT-TOO-MANY-EXTENSIONS" to CodeMeaning("a certificate has more extra fields than the limit and was not listed", BY_HAND),
        "ASN1-BUDGET" to CodeMeaning("a key or certificate is too complex to read and may not be listed", BY_HAND),
        "ASN1-TOO-DEEP" to CodeMeaning("a key or certificate is nested deeper than the limit and may not be listed", BY_HAND),
        "ASN1-MALFORMED" to CodeMeaning("the data looks like a key or certificate but is not a valid one"),
        "PEM-MALFORMED" to CodeMeaning("a text block that should hold a key or certificate cannot be decoded"),
        "CERT-MALFORMED" to CodeMeaning("the data is labelled as a certificate but is not a valid one"),
        "CERT-NONE" to CodeMeaning("no certificate was found where one was expected"),
        "KEY-UNSUPPORTED" to CodeMeaning("a key has a type or size that this tool cannot handle and may not be listed", BY_HAND),
        // signing information
        "SIGNING-BLOCK-MALFORMED" to CodeMeaning("the signing data of the app file is damaged and was not read", CHECK_BUILD),
        "SIGNING-SIGNER-MALFORMED" to CodeMeaning("the details of one signer are damaged and were not read", CHECK_BUILD),
        "SIGNING-BLOCK-TOO-LARGE" to CodeMeaning("the signing data is larger than the limit and was not read"),
        "SIGNING-ZIP64-UNSUPPORTED" to CodeMeaning("the app file uses a format for very large files, so its signing data was not read"),
        "SIGNING-KEY-UNSUPPORTED" to CodeMeaning("a signing key or certificate has a type or size that this tool cannot handle and was not listed"),
        // code, manifest and native libraries
        "DEX-MALFORMED" to CodeMeaning("a code file is damaged and was not read", CHECK_BUILD),
        "DEX-CHAIN-BROKEN" to CodeMeaning("a main code file is damaged and was not read; Android may refuse to run the app", CHECK_BUILD),
        "DEX-CONTAINER-BAD-SECTION" to CodeMeaning("a code file has a damaged part and was not read", CHECK_BUILD),
        "DEX-CALL-SITE-DAMAGED" to CodeMeaning("part of a code file is damaged, so some entries may be missing", CHECK_BUILD),
        "DEX-CONST-TRACKING-FAILED" to CodeMeaning("some values in the code could not be worked out, so a few entries may show less detail"),
        "RSA-SIZE-MAY-BE-WEAK" to CodeMeaning("the code can set an RSA key below 2048 bits, and the list does not show which size is used", "Check that place in the code."),
        "KEY-SIZE-NOT-CERTAIN" to CodeMeaning("the code can use more than one key size or curve, or sets a size that the scan cannot assign, so the list may not show the one in use", "Check that place in the code."),
        "MANIFEST-MALFORMED" to CodeMeaning("an app settings file is damaged and was not read", CHECK_BUILD),
        "NSC-CLEARTEXT-UNRESOLVED" to CodeMeaning("the app takes its cleartext setting from a resource that was not read or has more than one value; whether cleartext traffic is allowed is not known", CHECK_BUILD),
        "NSC-NOT-READ" to CodeMeaning("the app has its own network settings, but they were not read, or only in part; cleartext and pins are not fully known", CHECK_BUILD),
        "ELF-NOT-ELF" to CodeMeaning("a file named as a native library is not one"),
        "ELF-HEADER-TRUNCATED" to CodeMeaning("a native library is cut off at the start and was not read", CHECK_BUILD),
        "ELF-BAD-IDENT" to CodeMeaning("a native library is of an unknown kind and was not read"),
        "ELF-BAD-PHENTSIZE" to CodeMeaning("a native library has a damaged table of parts and was not read", CHECK_BUILD),
        "ELF-PHDR-TRUNCATED" to CodeMeaning("a native library has a cut-off table of parts and was not read", CHECK_BUILD),
        "ELF-PHNUM-EXTENDED" to CodeMeaning("a native library has more parts than this tool can read and was not read"),
        "COVERAGE-UNREAD" to CodeMeaning("some files could not be read when coverage was measured"),
        // code that is not in its usual place (C19)
        "DEX-OTHER-NAME" to CodeMeaning("files with another name hold DEX code, which was not read", "Ask the vendor what they are."),
        "DEX-IN-ARCHIVE" to CodeMeaning("packed files inside the app hold DEX code, which was not read", "Ask the vendor what they are."),
        "CLASSES-IN-ARCHIVE" to CodeMeaning("packed files inside the app hold Java class files, which were not read"),
        "ARCHIVE-NOT-LISTED" to CodeMeaning(
            "packed files inside the app could not be opened in full to see whether they hold code", "The vendor should check those files by hand.",
        ),
        "ELF-OTHER-NAME" to CodeMeaning("files not named .so are native programs or libraries and were not read"),
        "JS-OTHER-FOLDER" to CodeMeaning("JavaScript files outside the usual folders were searched for libraries, keys and pins"),
        // React Native bytecode
        "HERMES-NOT-READ" to CodeMeaning("the code of a React Native bundle (Hermes) could not be checked"),
        "HERMES-PARTLY-READ" to CodeMeaning("the code of a React Native bundle (Hermes) could be checked only in part", CHECK_BUILD),
        "HERMES-MODULES-UNKNOWN" to CodeMeaning("it is not known which library each part of a React Native bundle (Hermes) belongs to"),
        "HERMES-NOT-FOLLOWED" to CodeMeaning("calls into a crypto library in a React Native bundle (Hermes) can be missing from this list"),
        "HERMES-HASH-MISMATCH" to CodeMeaning("a React Native bundle (Hermes) does not match its own checksum", CHECK_BUILD),
        // size and time limits
        "LIMIT-BYTES" to CodeMeaning("a file is larger than the limit and was not scanned"),
        "LIMIT-DEX" to CodeMeaning("a code file is larger than the limit and was not scanned"),
        "LIMIT-ENTRY" to CodeMeaning("a file inside the app is larger than the limit and was not scanned"),
        "LIMIT-ENTRIES" to CodeMeaning("the app holds more files than the limit; the rest were not scanned"),
        "LIMIT-INFLATED" to CodeMeaning("the unpacked app is larger than the limit; the rest was not scanned"),
        "LIMIT-RATIO" to CodeMeaning("a file unpacks to far more than its packed size and was not scanned"),
        "LIMIT-NESTED" to CodeMeaning("the app holds more packed files inside packed files than the limit; the rest were not scanned"),
        "LIMIT-DEPTH" to CodeMeaning("files are packed inside each other too deeply; the inner ones were not scanned"),
        "LIMIT-PB-MESSAGES" to CodeMeaning("a settings file has more records than the limit and was not fully read"),
        "LIMIT-POOL-STRINGS" to CodeMeaning("a file's text list is larger or more repetitive than the limit and was not read"),
        "LIMIT-TABLE-ENTRIES" to CodeMeaning("a resource table has more entries or empty places than the limit and was not read"),
        "BUDGET-DEX-INSTRUCTIONS" to CodeMeaning("a code file has more instructions than the limit and was not fully scanned"),
        "BUDGET-ASN1-NODES" to CodeMeaning("the keys and certificates in a file are too complex to read within the limit"),
        "BUDGET-PB-MESSAGES" to CodeMeaning("a settings file needs more work than the limit allows and was not scanned"),
        "BUDGET-POOL-STRINGS" to CodeMeaning("a code file has more text entries than the limit and was not scanned"),
        "BUDGET-RAW-FINDINGS" to CodeMeaning("a file gave more results than the limit, so none of its results were kept"),
        "SPOOL-CAP" to CodeMeaning("temporary result storage reached its limit; the remaining files were not scanned"),
        "ASSET-CAP" to CodeMeaning("the list reached its limit; some keys, certificates or algorithms were left out"),
        "COMPONENT-CAP" to CodeMeaning("the list reached its limit; some libraries were left out"),
        // damaged files in the app file
        "ZIP-ENCRYPTED-ENTRY" to CodeMeaning("a file inside the app is password protected and was not read"),
        "ZIP-UNKNOWN-METHOD" to CodeMeaning("a file inside the app is packed in an unknown way and was not read"),
        "ZIP-DD-MISMATCH" to CodeMeaning("a file inside the app has two sizes that disagree and was not read", CHECK_BUILD),
        "ZIP-SIZE-MISMATCH" to CodeMeaning("a file inside the app does not have its stated size and was not read", CHECK_BUILD),
        "ZIP-CRC-MISMATCH" to CodeMeaning("a file inside the app has a wrong checksum and was not read", CHECK_BUILD),
        "ZIP-INFLATE-ERROR" to CodeMeaning("a file inside the app cannot be unpacked and was not read", CHECK_BUILD),
        // the scan itself
        "UNIT-FAILED" to CodeMeaning("the tool failed on a file, so its results are missing", REPORT_IT),
        "UNIT-STACK-OVERFLOW" to CodeMeaning("a file is nested too deeply for the tool, so its results are missing", REPORT_IT),
        "CHILD-OOM" to CodeMeaning("the scan ran out of memory before it finished", "Set CBOMATIC_HEAP to more than 2g and run again."),
        "CHILD-TIMEOUT" to CodeMeaning("the scan ran out of time before it finished", "Run again with a longer --timeout."),
        "CHILD-CRASHED" to CodeMeaning("the scan stopped suddenly before it finished", REPORT_IT),
    )

    /**
     * Skipped-diagnostic codes where a real key or certificate may be missing from the list: coverage names each of them
     * in an INFO signal (no level effect). Codes that only say "not a valid key" are not here.
     */
    public val notListed: Set<String> = setOf(
        "ASN1-BUDGET", "ASN1-TOO-DEEP", "CERT-TOO-LARGE", "CERT-TOO-MANY", "CERT-TOO-MANY-EXTENSIONS", "KEY-UNSUPPORTED", "MATERIAL-TOO-LARGE",
        "MATERIAL-TOO-MANY", "SIGNING-KEY-UNSUPPORTED",
    )

    private const val PARTIAL = "PARTIAL"

    /** The meaning of [code] from either table, or null. */
    public fun find(code: String): CodeMeaning? = codes[code] ?: other[code]

    /** The meaning of [code]; a code without one is a bug that `CodeMeaningsTest` finds. */
    public fun of(code: String): CodeMeaning = requireNotNull(find(code)) { "no meaning for $code" }

    /** `<code> - <meaning>[: <detail>]. <what to do>`: a message or warning line. Spaces in [detail] stay: it may be a file name. */
    public fun line(code: String, detail: String? = null): String {
        val m = of(code)
        val d = detail?.removeSuffix(".")?.takeIf { it.isNotEmpty() }
        return "$code - " + (if (d == null) m else m.copy(meaning = "${m.meaning}: $d")).text
    }

    /** A message about the scanned input, worded for a library. */
    public fun forLibrary(text: String, keep: List<String> = emptyList()): String {
        // The file names in [keep] are input, not wording: they are set aside and put back unchanged. Each step is one
        // pass, so a file named `0` is never replaced inside the mark of another name.
        val names = keep.filter { it.isNotEmpty() }.distinct().sortedByDescending { it.length }
        if (names.isEmpty()) return reworded(text)
        val masked = Regex(names.joinToString("|", transform = Regex::escape)).replace(text) { "\u0000${names.indexOf(it.value)}\u0000" }
        return MARK.replace(reworded(masked)) { m -> m.groupValues[1].toIntOrNull()?.let(names::getOrNull) ?: m.value }
    }

    private val MARK = Regex("\u0000([0-9]+)\u0000")

    private fun reworded(text: String): String = text
        // A library's coverage can be lower with all of its code read (a crypto provider), so no cause is claimed.
        .replace("not all of the app's code could be read, so this list is a lower bound", "this list is a lower bound")
        .replace("the app's", "the library's").replace("parts of the app", "parts of the library")
        .replace("part of the app ", "part of the library ").replace("inside the app ", "inside the library ")
        .replace("the app file", "the library file").replace("the app holds", "the library holds")
        // The cross-platform sentence of CBM-W003: a library has no network settings or signing of its own.
        .replace(" app: ", " library: ")
        .replace("DEX, native strings, NSC, signing and files show", "class files, native strings and files show")

    /** `<code> - <meaning>` for a code of either table; any other text unchanged. */
    public fun labelled(code: String): String = find(code)?.let { "$code - ${it.meaning}" } ?: code

    /** The two or three words for exit [code], for running text and the help. */
    public fun exitLabel(code: Int): String = exits.getValue(code).label

    internal fun exit(e: RunExit): CodeMeaning {
        if (e.missing.isNotEmpty()) {
            val rest = if (PARTIAL in e.reasons) "the other files were written, but the scan is partial; see Coverage" else "the CBOM and reports are complete"
            return CodeMeaning("${e.missing.joinToString(" and ")} could not be written; $rest", of("CBM-W011").whatToDo)
        }
        val x = exits.getValue(e.code)
        val which = when (e.code) {
            1 -> Severity.entries.firstOrNull { "FAIL_ON_${it.name}" in e.reasons }?.let { " (worst: ${it.name})" }
            5 -> CoverageLevel.entries.firstOrNull { "COVERAGE_${it.name}" in e.reasons }?.let { " (${it.name})" }
            else -> null
        }.orEmpty()
        val partial = if (PARTIAL in e.reasons && e.code in listOf(0, 1, 5)) "; some parts of the app were not scanned, which --allow-partial accepts" else ""
        val meaning = "${x.label}: ${x.explanation}$which$partial"
        return CodeMeaning(if (e.library) forLibrary(meaning) else meaning, x.whatToDo)
    }
}

/**
 * The exit of a run as every output states it (§4.5): the code, all reasons, and the files that could not be written
 * after a finished scan ([missing], relative paths; then the code is 3).
 */
public data class RunExit(val code: Int, val reasons: List<String>, val missing: List<String> = emptyList(), val library: Boolean = false) {
    public val meaning: CodeMeaning get() = CodeMeanings.exit(this)

    /** `exit <code> - <meaning>`, for the stdout line. */
    public val line: String get() = "exit $code - ${meaning.meaning}"

    /** [line] as a sentence, followed by what to do. */
    public val text: String get() = "exit $code - ${meaning.text}"
}

/** The exit the scan itself ended with. */
public val RunInfo.exit: RunExit get() = RunExit(exitCode, exitReasons)

/** [RunInfo.exit], worded for the kind of input. */
public val Inventory.exit: RunExit get() = RunExit(runInfo.exitCode, runInfo.exitReasons, library = subject.kind.isLibrary)
