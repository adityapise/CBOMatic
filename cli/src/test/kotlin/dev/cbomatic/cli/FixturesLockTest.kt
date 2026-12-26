package dev.cbomatic.cli

import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.fileSize
import kotlin.io.path.isRegularFile
import kotlin.io.path.name
import kotlin.io.path.readLines
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * DESIGN A.11: `fixtures/fixtures.lock` must describe `fixtures/bin/` exactly (SHA-256, size, sorted path), every
 * artefact has an `expected/<artefact>.expected.yaml` whose `sha256` matches the lock, and bin/ is within budget.
 */
class FixturesLockTest {
    private data class Entry(val sha256: String, val size: Long, val path: String)

    private val headerKeys = listOf("agp", "buildTools", "jdk", "sourceDateEpoch", "fixturesCommit", "stringfog")
    /** `bin/<file>`, or `bin/demo-bank-installed/<piece>` for the installed split set (FIX05; pieces have `_`). */
    private val entryLine = Regex("^([0-9a-f]{64})  ([0-9]+)  (bin/[a-z0-9.-]+(/[a-z0-9._-]+)?)$")

    private fun lockLines(): List<String> {
        assertTrue(Files.isRegularFile(ZooFixtures.lock), "fixtures/fixtures.lock is missing: ${ZooFixtures.REGENERATE}")
        return ZooFixtures.lock.readLines(Charsets.UTF_8)
    }

    private fun entries(): List<Entry> = lockLines().filterNot { it.startsWith("#") }.map { line ->
        val m = entryLine.matchEntire(line) ?: fail("fixtures.lock: bad line \"$line\": ${ZooFixtures.REGENERATE}")
        Entry(m.groupValues[1], m.groupValues[2].toLong(), m.groupValues[3])
    }

    /** Every file of bin/ and of its subfolders (the installed split set), sorted by its `bin/…` path. */
    private fun binFiles(): List<Path> = Files.walk(ZooFixtures.bin, 2).use { s -> s.filter { it.isRegularFile() }.toList() }.sortedBy { lockPath(it) }

    private fun lockPath(f: Path): String = "bin/" + ZooFixtures.bin.relativize(f).joinToString("/")

    @Test
    fun `header has the A11 keys and the StringFog version in order`() {
        val header = lockLines().takeWhile { it.startsWith("#") }
        assertEquals(headerKeys, header.map { it.removePrefix("# ").substringBefore('=') }, "fixtures.lock header: ${ZooFixtures.REGENERATE}")
        header.forEach { assertTrue(it.substringAfter('=').isNotBlank(), "fixtures.lock: empty value in \"$it\"") }
    }

    @Test
    fun `lock matches bin byte for byte`() {
        val locked = entries()
        assertEquals(locked.map { it.path }.sorted(), locked.map { it.path }, "fixtures.lock is not sorted by path: ${ZooFixtures.REGENERATE}")
        val actual = binFiles().associateBy { lockPath(it) }
        val problems = mutableListOf<String>()
        val lockedPaths = locked.map { it.path }.toSet()
        actual.keys.filterNot { it in lockedPaths }.forEach { problems += "$it: in bin/ but not in fixtures.lock" }
        for (e in locked) {
            val file = actual[e.path]
            when {
                file == null -> problems += "${e.path}: in fixtures.lock but missing from bin/"
                file.fileSize() != e.size -> problems += "${e.path}: size ${file.fileSize()} != locked ${e.size}"
                ZooFixtures.sha256(file) != e.sha256 -> problems += "${e.path}: SHA-256 differs from fixtures.lock"
            }
        }
        if (problems.isNotEmpty()) fail("fixtures/bin/ does not match fixtures.lock (${ZooFixtures.REGENERATE}):\n" + problems.joinToString("\n"))
    }

    @Test
    fun `every artefact has an expected yaml with the locked sha256`() {
        // Split set pieces (a subfolder) have no expected yaml of their own: SplitSetFixtureTest checks them.
        val locked = entries().map { it.path.removePrefix("bin/") to it.sha256 }.filterNot { '/' in it.first }.toMap()
        val artefacts = locked.keys.filterNot { it.endsWith(".mapping.txt") }.sorted()
        val problems = mutableListOf<String>()
        for (a in artefacts) {
            val y = ZooFixtures.expected.resolve("$a.expected.yaml")
            if (!Files.isRegularFile(y)) {
                problems += "$a: no expected/$a.expected.yaml"
                continue
            }
            val lines = y.readLines(Charsets.UTF_8)
            val artefact = lines.firstOrNull { it.startsWith("artefact:") }?.substringAfter(':')?.trim()
            val sha = lines.firstOrNull { it.startsWith("sha256:") }?.substringAfter(':')?.trim()
            if (artefact != a) problems += "expected/$a.expected.yaml: artefact is \"$artefact\""
            if (sha != locked[a]) problems += "expected/$a.expected.yaml: sha256 $sha != fixtures.lock ${locked[a]}"
        }
        Files.list(ZooFixtures.expected).use { s -> s.map { it.name }.sorted().toList() }
            .filter { it.endsWith(".expected.yaml") }
            .filterNot { it.removeSuffix(".expected.yaml") in artefacts }
            .forEach { problems += "expected/$it: artefact not in fixtures.lock" }
        if (problems.isNotEmpty()) fail("expected/*.yaml out of step (${ZooFixtures.REGENERATE}):\n" + problems.joinToString("\n"))
    }

    @Test
    fun `bin is within the A11 size budget`() {
        val files = binFiles()
        files.forEach {
            val max = if (it.name == ZooFixtures.FLUTTER_APK) ZooFixtures.FLUTTER_RESERVE_BYTES else ZooFixtures.MAX_FILE_BYTES
            assertTrue(it.fileSize() <= max, "${it.name}: ${it.fileSize()} bytes > $max")
        }
        val total = files.sumOf { it.fileSize() }
        val flutter = files.firstOrNull { it.name == ZooFixtures.FLUTTER_APK }?.fileSize() ?: 0L
        assertTrue(total <= ZooFixtures.MAX_BIN_BYTES, "bin/ is $total bytes > 40 MB")
        assertTrue(total - flutter <= ZooFixtures.MAX_BIN_BYTES - ZooFixtures.FLUTTER_RESERVE_BYTES, "bin/ without Flutter is ${total - flutter} bytes > 30 MB")
    }
}
