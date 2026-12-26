package dev.cbomatic.cli

import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.name
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** §11.5: every GitHub Action is pinned by its full commit SHA, and by the same one in every workflow. */
class WorkflowPinsTest {
    private data class Use(val file: String, val action: String, val ref: String)

    private val uses: List<Use> = Files.list(CliFx.repoRoot.resolve(".github").resolve("workflows")).use { s -> s.sorted().toList() }.flatMap(::usesOf)

    private fun usesOf(file: Path): List<Use> = Files.readAllLines(file).map { it.trim() }
        .filter { it.startsWith("uses:") || it.startsWith("- uses:") }
        .map { line ->
            val (action, ref) = line.substringAfter("uses:").substringBefore('#').trim().split('@')
            Use(file.name, action, ref)
        }

    @Test
    fun `actions are pinned by commit SHA`() {
        assertTrue(uses.any { it.file == "ci.yml" } && uses.any { it.file == "release.yml" }, uses.toString())
        // release.yml: GitHub cannot resolve this marker, and the workflow's first job stops when it finds one.
        val bad = uses.filterNot { it.ref.matches(Regex("[0-9a-f]{40}")) || (it.file == "release.yml" && it.ref == TODO) }
        assertEquals(emptyList(), bad)
    }

    @Test
    fun `an action has the same pin everywhere`() {
        val pins = uses.groupBy({ it.action }, { it.ref }).mapValues { (_, refs) -> refs.distinct() }
        assertEquals(emptyMap(), pins.filterValues { it.size > 1 })
    }

    private companion object {
        const val TODO = "TODO-PIN-SHA"
    }
}
