package dev.cbomatic.analyzers.hermes

import java.nio.file.Path
import kotlin.io.path.readText
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** What the docs say is known is what the tool knows (H08b). */
class ReactNativeDocsTest {
    private val section: String = Path.of("../docs/reading-results.md").readText().replace("\r\n", "\n")
        .substringAfter("\n### React Native\n").substringBefore("\n## ")

    @Test
    fun `the versions and the preset in the docs are those of the list`() {
        val rows = Regex("(?m)^\\| (crypto-js|node-forge|jsencrypt) \\| (.+) \\|$").findAll(section).associate { it.groupValues[1] to it.groupValues[2] }
        assertEquals(HbcLibraryFile.bundled.filter { it.versions.isNotEmpty() }.map { it.library }.toSortedSet().associateWith { HbcLibraryFile.versions(it) }, rows.toSortedMap())
        assertTrue(HbcLibraryFile.PRESET in section, "no preset in the docs")
        val bytecode = HbcLibraryFile.bundled.flatMap { it.prints.keys }.toSortedSet().toList()
        assertTrue("Hermes bytecode ${bytecode.dropLast(1).joinToString(", ")} or ${bytecode.last()}" in section, "bytecode $bytecode")
    }
}
