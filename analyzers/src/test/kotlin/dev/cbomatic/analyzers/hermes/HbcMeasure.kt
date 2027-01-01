package dev.cbomatic.analyzers.hermes

import java.lang.management.ManagementFactory
import java.lang.management.MemoryType
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.extension
import kotlin.io.path.name
import kotlin.io.path.readBytes
import kotlin.streams.asSequence

/**
 * What reading one Hermes bundle takes (board item H09), as numbers only: no name or text of the bundle is printed.
 * `js-libraries/measure.py` runs [main] on the classpath of the analyzers, without any test library.
 *
 * The calls that our own test apps mark with their expected answer (`T01|crypto-js|AES.encrypt`) are counted as found, noted
 * or silent, by their place, as `HbcLibraryCallsTest` does. `new JSEncrypt` and setting its key count with a finding on the
 * same object. Noted: the place is one of those a note counts, or a limit or unknown modules leave everything out.
 */
internal object HbcMeasure {
    private val MARKER = Regex("[TN]\\d\\d\\|.*")

    private class Call(val function: Int, val fact: HbcFact.Call)

    fun measure(bytes: ByteArray, heldBudget: Long = HbcModules.HELD_BUDGET): Map<String, Long> {
        System.gc()
        val pools = ManagementFactory.getMemoryPoolMXBeans().filter { it.type == MemoryType.HEAP }
        pools.forEach { it.resetPeakUsage() }
        val start = System.nanoTime()
        val file = HbcFile.read(bytes)
        fun marker(call: HbcFact.Call): String? = call.arguments.orEmpty().filterIsInstance<HbcValue.Text>()
            .map { file.strings[it.string].text() }.lastOrNull { MARKER.matches(it) }
        val candidates = HbcCandidates(HbcCallRules.WANTED)
        // The calls of the functions that have a marked one.
        val calls = ArrayList<Call>()
        var noFacts = 0
        val dataflow = HbcDataflow(file)
        val modules = HbcModules.readHolding(file, dataflow, heldBudget) { facts ->
            candidates.see(facts)
            if (facts.error != null) noFacts += facts.functions.size
            val here = facts.facts.filterIsInstance<HbcFact.Call>()
            if (here.any { marker(it) != null }) for (function in facts.functions) here.mapTo(calls) { Call(function, it) }
        }
        val libraries = if (modules.error == null) HbcLibraries(file, modules, HbcLibraryFile.bundled) else null
        val all = libraries?.let { HbcCallRules(file, it, "").run(candidates.found, candidates.bare, candidates.isBareLeft) }.orEmpty()
        val findings = if (modules.charge(0)) all else emptyList()
        val millis = (System.nanoTime() - start) / 1_000_000
        val peak = pools.sumOf { it.peakUsage.used } shr 20
        val overLimit = libraries?.isOverLimit == true || !modules.charge(0)

        // The counters, before the questions below add to them.
        val numbers = linkedMapOf(
            "version" to file.version.toLong(), "functions" to file.functions.size.toLong(), "no_facts" to noFacts.toLong(),
            "ms" to millis, "heap_peak_mib" to peak,
            "function_steps" to dataflow.highestFunctionSteps, "limit_function_steps" to HbcDataflow.FUNCTION_STEPS,
            "file_steps" to dataflow.usedFileSteps, "limit_file_steps" to HbcDataflow.FILE_STEPS,
            "module_steps" to modules.moduleSteps, "limit_module_steps" to HbcModules.MODULE_STEPS,
            "question_steps" to modules.usedQuestionSteps, "limit_question_steps" to HbcModules.ALL_QUESTION_STEPS,
            "held" to modules.usedHeldBudget, "limit_held" to heldBudget,
            "kept" to modules.keptCost, "limit_kept" to HbcModules.KEPT_BUDGET,
            "modules_unknown" to if (modules.error != null) 1L else 0L,
            "held_lost" to if (modules.isHeldLost) 1L else 0L,
            "over_limit" to if (overLimit) 1L else 0L,
            "library_files" to (libraries?.files?.size ?: 0).toLong(),
            "findings" to findings.size.toLong(),
            "noted_uses" to (libraries?.notFollowed?.values?.sum() ?: 0).toLong(),
        )

        val offsets = findings.mapNotNullTo(HashSet()) { it.loc.offset }
        fun isFinding(call: Call) = file.functions[call.function].offset.toLong() + call.fact.offset in offsets
        fun made(call: Call) = if (call.fact.kind == HbcCallKind.CONSTRUCT) call.fact.offset else ((call.fact.callee as? HbcValue.Path)?.base as? HbcValue.Result)?.offset
        val byFunction = calls.groupBy { it.function }
        var marked = 0
        var findingCalls = 0
        var noted = 0
        var silent = 0
        var wrong = 0
        for (call in calls) {
            val marker = marker(call.fact) ?: continue
            val expected = marker.substringAfter('|')
            val library = expected.substringBefore('|')
            val name = libraries?.name(call.function, call.fact.callee)?.let { (of, names) ->
                val rest = if (of == "jsencrypt") names.drop(1) else names
                "$of|" + rest.joinToString(".").ifEmpty { "new JSEncrypt" }
            }
            if (name != null && (marker.startsWith("N") || name != expected)) wrong++
            if (!marker.startsWith("T")) continue
            marked++
            val isPart = library == "jsencrypt" && (expected.endsWith("|new JSEncrypt") || expected.endsWith("|setPublicKey"))
            val same = isPart && byFunction.getValue(call.function).any { made(it) == made(call) && isFinding(it) }
            when {
                isFinding(call) || same -> findingCalls++
                modules.error != null || overLimit && libraries?.files?.values?.any { it.library == library && it.names != null } == true -> noted++
                libraries != null && HbcLibraries.Place(call.function, HbcBody.HeldBy.CALL, call.fact.offset) in libraries.places -> noted++
                else -> silent++
            }
        }
        numbers += mapOf(
            "marked" to marked.toLong(), "found" to findingCalls.toLong(), "noted" to noted.toLong(),
            "silent" to silent.toLong(), "wrong" to wrong.toLong(),
        )
        return numbers
    }

    /** One line for each bundle, with the held budget of the scanner and with four times as much. */
    fun run(bundles: List<Path>) {
        for (path in bundles) for (times in listOf(1, 4)) {
            val numbers = measure(path.readBytes(), HbcModules.HELD_BUDGET * times)
            println("HbcMeasure ${path.name} times=$times " + numbers.entries.joinToString(" ") { "${it.key}=${it.value}" })
        }
    }

    fun bundles(folder: Path): List<Path> =
        Files.walk(folder).use { walk -> walk.asSequence().filter { it.extension == "hbc" }.sorted().toList() }

    /** Each argument is a `.hbc` file or a folder of them. */
    @JvmStatic
    fun main(args: Array<String>) {
        require(args.isNotEmpty()) { "usage: HbcMeasure <.hbc file or folder> ..." }
        run(args.map(Path::of).flatMap { if (Files.isDirectory(it)) bundles(it) else listOf(it) })
    }
}
