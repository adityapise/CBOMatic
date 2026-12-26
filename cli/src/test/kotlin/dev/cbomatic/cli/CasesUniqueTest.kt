package dev.cbomatic.cli

import java.nio.file.Files
import kotlin.io.path.readLines
import kotlin.io.path.writeText
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * DESIGN A.11 / §10 #1: no two crypto-zoo cases share an asset identity (per app), every §5.1.4 sink row and every
 * §5.1.2 row-1/row-2 source has a positive case, and the expected yaml of each zoo artefact covers exactly the cases
 * of CASES.md. Writes the cases-per-sink table to build/reports/zoo/cases-per-sink.md.
 */
class CasesUniqueTest {
    private data class Row(val case: String, val lang: String, val kind: String, val sinks: List<String>, val sources: List<String>, val identities: List<String>)

    private val sinkRows = listOf(
        "S-GETINSTANCE", "S-KEYGENSPEC", "S-SECRETKEYSPEC", "S-IVSPEC", "S-PBE", "S-SECURERANDOM",
        "S-KEYSTORE-LOAD", "S-SSL", "S-MATERIAL", "S-TINK", "S-DIGEST-KDF",
    )
    private val sourceRows = listOf(
        "R1-CONST", "R1-CONCAT", "R1-STRINGBUILDER", "R1-STRING-CONCAT", "R1-ZERO-ARRAY", "R1-ARRAY-DATA",
        "R1-FILLED-ARRAY", "R1-OR-INT", "R1-GETBYTES", "R1-TOCHARARRAY", "R1-DEVICE-ID", "R2-STATIC-INLINED", "R2-CLINIT",
    )
    private val kinds = Regex("positive|negative|miss|fp|config|dup:[0-9]{3}")
    private val cellSplit = Regex("""(?<!\\)\|""")

    private fun list(cell: String, sep: String): List<String> = cell.split(sep).map { it.trim() }.filter { it.isNotEmpty() && it != "-" }

    private fun rows(): List<Row> {
        assertTrue(Files.isRegularFile(ZooFixtures.cases), "fixtures/crypto-zoo/CASES.md is missing")
        val rows = ZooFixtures.cases.readLines(Charsets.UTF_8).filter { Regex("^\\| [0-9]{3} \\|").containsMatchIn(it) }.map { line ->
            val c = line.trim().removePrefix("|").removeSuffix("|").split(cellSplit).map { it.trim().replace("\\|", "|") }
            if (c.size != 7) fail("CASES.md: expected 7 columns in \"$line\"")
            val kind = c[2]
            if (!kinds.matches(kind)) fail("CASES.md case ${c[0]}: unknown kind \"$kind\"")
            if (c[1] != "both" && c[1] != "kt") fail("CASES.md case ${c[0]}: lang must be both or kt")
            Row(c[0], c[1], kind, list(c[3], ","), list(c[4], ","), list(c[5].removeSurrounding("`"), ";"))
        }
        assertEquals(rows.map { it.case }.distinct(), rows.map { it.case }, "CASES.md: duplicate case number")
        assertEquals(rows.map { it.case }.sorted(), rows.map { it.case }, "CASES.md: cases not in number order")
        rows.forEach { assertTrue(it.identities.isNotEmpty(), "CASES.md case ${it.case}: no identity") }
        return rows
    }

    @Test
    fun `no two cases share an asset identity`() {
        val all = rows()
        val byCase = all.associateBy { it.case }
        val problems = mutableListOf<String>()
        for (lang in listOf("java", "kotlin")) {
            val app = all.filter { it.lang == "both" || lang == "kotlin" }
            val owner = sortedMapOf<String, String>()
            for (r in app.filterNot { it.kind.startsWith("dup:") }) {
                for (id in r.identities) {
                    val prev = owner.putIfAbsent(id, r.case)
                    if (prev != null && prev != r.case) problems += "zoo-$lang: cases $prev and ${r.case} share identity $id"
                    if (prev == r.case) problems += "zoo-$lang: case ${r.case} lists identity $id twice"
                }
            }
            for (r in app.filter { it.kind.startsWith("dup:") }) {
                val target = byCase[r.kind.removePrefix("dup:")] ?: fail("case ${r.case}: ${r.kind} names no case")
                r.identities.filterNot { it in target.identities }.forEach { problems += "zoo-$lang: dup case ${r.case} has identity $it that case ${target.case} does not" }
            }
        }
        if (problems.isNotEmpty()) fail("CASES.md asset identities are not unique:\n" + problems.joinToString("\n"))
    }

    @Test
    fun `every sink row and every row-1 and row-2 source has a positive case`() {
        val positive = rows().filter { it.kind == "positive" }
        val table = StringBuilder("| Sink / source | Positive cases |\n|---|---|\n")
        val missing = mutableListOf<String>()
        for (id in sinkRows + sourceRows) {
            val cases = positive.filter { id in it.sinks || id in it.sources }.map { it.case }
            if (cases.isEmpty()) missing += id
            table.append("| ").append(id).append(" | ").append(cases.size).append(": ").append(cases.joinToString(" ")).append(" |\n")
        }
        val unknown = rows().flatMap { it.sinks + it.sources }.distinct().filterNot { it in sinkRows || it in sourceRows }
        val report = ZooFixtures.repoRoot.resolve("cli/build/reports/zoo")
        Files.createDirectories(report)
        report.resolve("cases-per-sink.md").writeText(table.toString(), Charsets.UTF_8)
        println(table)
        assertTrue(unknown.isEmpty(), "CASES.md uses unknown sink/source IDs: $unknown")
        assertTrue(missing.isEmpty(), "no positive case for: $missing")
    }

    @Test
    fun `zoo expected yaml covers exactly the cases of CASES-md`() {
        val all = rows()
        val caseLine = Regex("^  - case: ([a-z]{2}[0-9]{3})\\b")
        val artefacts = mapOf(
            "zoo-java-debug.apk" to ("jv" to setOf()),
            "zoo-java-r8.apk" to ("jv" to setOf()),
            "zoo-kotlin-debug.apk" to ("kt" to setOf("053")),
            "zoo-kotlin-r8.apk" to ("kt" to setOf()),
            "zoo-kotlin-r8.aab" to ("kt" to setOf("054")),
        )
        val problems = mutableListOf<String>()
        for ((artefact, spec) in artefacts) {
            val (prefix, kotlinOnly) = spec
            val want = all.filter { it.lang == "both" || it.case in kotlinOnly }.map { prefix + it.case }.toSortedSet()
            val file = ZooFixtures.expected.resolve("$artefact.expected.yaml")
            if (!Files.isRegularFile(file)) {
                problems += "$artefact: no expected yaml"
                continue
            }
            val have = file.readLines(Charsets.UTF_8).mapNotNull { caseLine.find(it)?.groupValues?.get(1) }.toSortedSet()
            (want - have).forEach { problems += "$artefact: case $it has no expectation" }
            (have - want).forEach { problems += "$artefact: case $it is not in CASES.md for this artefact" }
        }
        if (problems.isNotEmpty()) fail(problems.joinToString("\n"))
    }
}
