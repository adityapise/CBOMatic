package dev.cbomatic.outputs

import java.nio.file.Files
import java.nio.file.Path

/**
 * Reads `spikes/results/M0-13-fields.yaml` (the M0-13 source of every field name) without a YAML library: the file
 * has a fixed, simple shape (`- { name: "X", page: N }` items, `sr:`/`assetType:`/`dataFields: [...]` entries).
 * Shared by the CSV writer tests here and the template test of `:cli` (JAN02).
 */
object FrozenFieldNames {
    private val file: Path = listOf(Path.of("..", "spikes", "results", "M0-13-fields.yaml"), Path.of("spikes", "results", "M0-13-fields.yaml"))
        .first { Files.isRegularFile(it) }
    private val lines: List<String> = Files.readAllLines(file, Charsets.UTF_8)
    private val nameItem = Regex("^\\s+- \\{ name: \"([^\"]+)\"")
    private val groupKey = Regex("^    ([A-Za-z]+):\\s*$")
    private val quoted = Regex("\"([^\"]*)\"")

    private fun section(top: String): List<String> {
        val start = lines.indexOfFirst { it == "$top:" }
        require(start >= 0) { "no section $top" }
        return lines.drop(start + 1).takeWhile { it.isEmpty() || it.startsWith(" ") || it.startsWith("#") }
    }

    /** Table 8 element names in order. */
    val table8: List<String> = section("certInTable8").mapNotNull { nameItem.find(it)?.groupValues?.get(1) }

    /** Table 9 groups → field names, in order. */
    val table9: LinkedHashMap<String, List<String>> = LinkedHashMap<String, List<String>>().also { out ->
        var group: String? = null
        val acc = mutableListOf<String>()
        for (l in section("certInTable9")) {
            val g = groupKey.find(l)?.groupValues?.get(1)
            if (g != null) {
                group?.let { out[it] = acc.toList() }
                group = g
                acc.clear()
                continue
            }
            nameItem.find(l)?.let { acc += it.groupValues[1] }
        }
        group?.let { out[it] = acc.toList() }
    }

    /** SBI Appendix-T columns. */
    val appendixTColumns: List<String> =
        section("sbiAppendixT").first { it.trim().startsWith("columns:") }.let { l -> quoted.findAll(l).map { it.groupValues[1] }.toList() }

    /** SBI Appendix-T groups: (sr, assetType, dataFields). */
    val appendixTGroups: List<Triple<String, String, List<String>>> = buildList {
        val s = section("sbiAppendixT")
        var sr: String? = null
        var type: String? = null
        for (l in s) {
            val t = l.trim()
            when {
                t.startsWith("- sr:") -> sr = quoted.find(t)?.groupValues?.get(1)
                t.startsWith("assetType:") -> type = quoted.find(t)?.groupValues?.get(1)
                t.startsWith("dataFields:") -> add(Triple(requireNotNull(sr), requireNotNull(type), quoted.findAll(t).map { it.groupValues[1] }.toList()))
            }
        }
    }
}
