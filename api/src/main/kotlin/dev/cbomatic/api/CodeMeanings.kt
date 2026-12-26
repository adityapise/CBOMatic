package dev.cbomatic.api

import java.util.SortedMap

/** What a code means in plain English, and what the user can do about it (one or more sentences; null when nothing helps). */
public data class CodeMeaning(val meaning: String, val whatToDo: String? = null) {
    /** The meaning as a sentence, followed by what to do. */
    public val text: String get() = if (whatToDo == null) "$meaning." else "$meaning. $whatToDo"
}

/**
 * The one table of meanings (§4.5, owner 22 Dec 2026): every exit code and every `CBM-E` / `CBM-W` code. No output shows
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
            "AAR/JAR files cannot be scanned yet; this arrives in v0.2",
            "Scan your SDK inside a host app with --subject-packages (docs/sdk-in-host.md).",
        ),
        "CBM-E003" to CodeMeaning("XAPK files cannot be scanned directly", "Unzip and pass the APKs or the .apks set."),
        "CBM-E004" to CodeMeaning("the app file is encrypted", "Pass the unencrypted build."),
        "CBM-E005" to CodeMeaning(
            "the file is damaged or built in a way that Android would refuse to install",
            "Check the build; --force-anomalous scans it anyway.",
        ),
        "CBM-E006" to CodeMeaning("the output folder cannot be used", "Use a new folder."),
        "CBM-E007" to CodeMeaning("the input file is missing or cannot be read", "Check the file name and the folder."),
        "CBM-E008" to CodeMeaning("the file is not an Android app", "Pass an APK, .apks set or AAB."),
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
    )

    private const val PARTIAL = "PARTIAL"

    /** The meaning of [code]; a code without one is a bug that `CodeMeaningsTest` finds. */
    public fun of(code: String): CodeMeaning = codes.getValue(code)

    /** `<code> - <meaning>[: <detail>]. <what to do>`: a message or warning line. Spaces in [detail] stay: it may be a file name. */
    public fun line(code: String, detail: String? = null): String {
        val m = of(code)
        val d = detail?.removeSuffix(".")?.takeIf { it.isNotEmpty() }
        return "$code - " + (if (d == null) m else m.copy(meaning = "${m.meaning}: $d")).text
    }

    /** `<code> - <meaning>` for a `CBM-` code; any other code (`ASSET-CAP`, …) unchanged. */
    public fun labelled(code: String): String = codes[code]?.let { "$code - ${it.meaning}" } ?: code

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
        return CodeMeaning("${x.label}: ${x.explanation}$which$partial", x.whatToDo)
    }
}

/**
 * The exit of a run as every output states it (§4.5): the code, all reasons, and the files that could not be written
 * after a finished scan ([missing], relative paths; then the code is 3).
 */
public data class RunExit(val code: Int, val reasons: List<String>, val missing: List<String> = emptyList()) {
    public val meaning: CodeMeaning get() = CodeMeanings.exit(this)

    /** `exit <code> - <meaning>`, for the stdout line. */
    public val line: String get() = "exit $code - ${meaning.meaning}"

    /** [line] as a sentence, followed by what to do. */
    public val text: String get() = "exit $code - ${meaning.text}"
}

/** The exit the scan itself ended with. */
public val RunInfo.exit: RunExit get() = RunExit(exitCode, exitReasons)
