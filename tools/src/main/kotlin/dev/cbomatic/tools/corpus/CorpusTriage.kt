package dev.cbomatic.tools.corpus

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths

/** The owner's verdict on one rule hit; [verdict] is null until the owner fills it in. */
internal data class TriageEntry(val bomRef: String, val ruleId: String, val verdict: String?, val note: String) {
    val key: Pair<String, String> get() = bomRef to ruleId
}

/**
 * `corpus/triage/<id>.yaml` (DESIGN A.18): a list of `{bomRef, ruleId, verdict, note}` for every hit at MEDIUM or above
 * and for every hit of a labelled app. A new run keeps the verdicts and notes already written; a judged hit that no
 * longer occurs stays at the end of the file, and the report does not count it.
 */
public object CorpusTriage {
    internal val VERDICTS = listOf("TP", "FP", "UNSURE")
    private const val EVIDENCE_MAX = 160

    /** `corpusTriage <repoRoot> <scansDir>`. */
    @JvmStatic
    public fun main(args: Array<String>) {
        require(args.size == 2) { "usage: corpusTriage <repoRoot> <scansDir>" }
        val corpus = Paths.get(args[0]).resolve("corpus")
        val dir = Files.createDirectories(corpus.resolve("triage"))
        for (app in CorpusManifest.load(corpus.resolve("fdroid.csv"))) {
            val file = dir.resolve("${app.id}.yaml")
            val hits = toJudge(app, ScanOutput.load(Paths.get(args[1]).resolve(app.id)).hits)
            Files.writeString(file, render(app, hits, load(file)))
            println("${app.id}: ${hits.size} hits")
        }
    }

    internal fun toJudge(app: CorpusApp, hits: List<Hit>): List<Hit> = hits.filter { app.labelled || it.mediumOrAbove }

    /** An absent file has no entries. */
    internal fun load(file: Path): List<TriageEntry> {
        if (!Files.isRegularFile(file)) return emptyList()
        val at = file.fileName.toString()
        val entries = CorpusYaml.list(CorpusYaml.load(file) ?: emptyList<Any>(), at).mapIndexed { i, e ->
            val here = "$at[$i]"
            val m = CorpusYaml.map(e, here)
            require(m.keys == setOf("bomRef", "ruleId", "verdict", "note")) { "$here: the keys must be bomRef, ruleId, verdict, note" }
            val verdict = m["verdict"]?.toString()?.ifEmpty { null }
            require(verdict == null || verdict in VERDICTS) { "$here: verdict '$verdict' is not one of $VERDICTS" }
            TriageEntry(m["bomRef"].toString(), m["ruleId"].toString(), verdict, m["note"]?.toString().orEmpty())
        }
        require(entries.map { it.key }.toSet().size == entries.size) { "$at: the same bomRef and ruleId twice" }
        return entries
    }

    internal fun render(app: CorpusApp, hits: List<Hit>, earlier: List<TriageEntry>): String = buildString {
        val known = earlier.associateBy { it.key }
        append("# Triage of ${app.id}, ${app.fileName}: ").append(if (app.labelled) "every hit" else "every hit at MEDIUM or above").append(".\n")
        append("# Owner: set verdict to TP (the finding is right), FP (it is wrong) or UNSURE. Written by :tools:corpusTriage, which\n")
        append("# keeps the verdicts and notes; the comments come from the scan and are written again each time.\n")
        if (hits.isEmpty()) append("[]\n")
        for (hit in hits) {
            append("# ${comment("${hit.severity} ${hit.asset}; owner: ${hit.owner}")}\n")
            if (hit.evidence.isNotEmpty()) append("#   ${comment(hit.evidence)}\n")
            append(entry(known[hit.key] ?: TriageEntry(hit.bomRef, hit.ruleId, null, "")))
        }
        val current = hits.map { it.key }.toSet()
        val gone = earlier.filter { it.key !in current && it.verdict != null }
        if (gone.isNotEmpty() && hits.isNotEmpty()) append("# Judged earlier, no longer reported:\n")
        if (hits.isNotEmpty()) gone.forEach { append(entry(it)) }
    }

    private fun entry(e: TriageEntry): String =
        "- { bomRef: ${quote(e.bomRef)}, ruleId: ${quote(e.ruleId)}, verdict: ${e.verdict.orEmpty().ifEmpty { "\"\"" }}, note: ${quote(e.note)} }\n"

    private fun quote(s: String): String = "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n") + "\""

    /** Text from the APK on one comment line: printable ASCII only, cut to [EVIDENCE_MAX]. */
    private fun comment(s: String): String =
        s.map { if (it in ' '..'~') it else '?' }.joinToString("").let { if (it.length > EVIDENCE_MAX) it.take(EVIDENCE_MAX) + "..." else it }
}
