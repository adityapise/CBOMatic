package dev.cbomatic.cli

import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.fail
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource

/**
 * §10 #10, A.18: the full output of four scans, byte for byte (minus `scan.log`). Only `./gradlew test -PupdateGoldens`
 * rewrites the goldens; the owner reviews the diff.
 */
class GoldenTest {
    @TempDir
    lateinit var dir: Path

    @ParameterizedTest
    @EnumSource(Golden::class)
    fun `output equals the golden`(golden: Golden) {
        val actual = OutputTree.read(Goldens.scan(golden, dir))
        assertEquals(emptyList(), LocalTraces.find(actual, listOf(dir)), "local path or user name in the output")
        if (Goldens.updating) Goldens.write(golden, actual)
        requireGolden(golden)
        OutputTree.read(golden.dir).difference(actual)?.let { fail("golden ${golden.folder} differs; ${Goldens.UPDATE_HINT}\n$it") }
    }

    @ParameterizedTest
    @EnumSource(Golden::class)
    fun `checked-in golden has no absolute path, no user name and no scan log`(golden: Golden) {
        if (Goldens.updating) return // the other test checks the new files before it writes them
        requireGolden(golden)
        val tree = OutputTree.read(golden.dir)
        assertEquals(OutputTree.FILES, tree.files.keys.toList())
        assertFalse(Files.exists(golden.dir.resolve(OutputFolder.SCAN_LOG)), "scan.log must not be checked in")
        assertEquals(emptyList(), LocalTraces.find(tree))
    }

    @Test
    fun `only the four goldens are checked in`() {
        if (Goldens.updating) return
        val folders = Files.list(Goldens.root).use { s -> s.map { it.fileName.toString() }.sorted().toList() }
        assertEquals(Golden.entries.map { it.folder }.sorted(), folders)
    }

    private fun requireGolden(golden: Golden) {
        if (!Files.isDirectory(golden.dir)) fail("golden ${golden.folder} is missing; ${Goldens.UPDATE_HINT}")
    }
}
