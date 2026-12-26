package dev.cbomatic.cli

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The golden mismatch message (A.18: first differing file, unified diff of at most 200 lines) and the path/user grep. */
class GoldenDiffTest {
    private fun tree(vararg files: Pair<String, String>) = OutputTree.of(files.associate { (name, text) -> name to text.toByteArray() })

    private fun numbered(n: Int) = (1..n).map { "line $it" }

    private fun List<String>.text() = joinToString("\n", postfix = "\n")

    @Test
    fun `equal trees have no difference`() {
        assertNull(tree("a" to "x\n").difference(tree("a" to "x\n")))
    }

    @Test
    fun `a changed line is shown with its context and the other files are listed`() {
        val old = numbered(20)
        val new = old.toMutableList().also { it[9] = "changed" }
        val message = tree("a" to "same", "b" to old.text(), "c" to "1").difference(tree("a" to "same", "b" to new.text(), "c" to "2"))
        val expected = listOf(
            "first differing file: b", "--- expected/b", "+++ actual/b", "@@ -7,7 +7,7 @@",
            " line 7", " line 8", " line 9", "-line 10", "+changed", " line 11", " line 12", " line 13",
            "other differing files: c",
        )
        assertEquals(expected.text(), message)
    }

    @Test
    fun `separate changes give separate hunks with the right line numbers`() {
        val old = numbered(40)
        val new = old.toMutableList().also {
            it.removeAt(29)
            it.add(5, "added")
        }
        val headers = UnifiedDiff.of("f", old.text(), new.text()).lines().filter { it.startsWith("@@") }
        assertEquals(listOf("@@ -3,6 +3,7 @@", "@@ -27,7 +28,6 @@"), headers)
    }

    @Test
    fun `missing and unexpected files are named`() {
        assertContains(assertNotNull(tree("a" to "x").difference(tree())), "a (expected, but not written)")
        assertContains(assertNotNull(tree().difference(tree("a" to "x"))), "a (not expected, but written)")
    }

    @Test
    fun `a line-ending or BOM difference is visible`() {
        val diff = UnifiedDiff.of("f.csv", "\uFEFFa\r\nb\r\n", "a\nb\r\n")
        assertContains(diff, "-\\uFEFFa\\r\n+a\n")
    }

    @Test
    fun `a long diff is cut at 200 lines`() {
        for (n in listOf(300, 5000)) {
            val lines = UnifiedDiff.of("f", numbered(n).text(), numbered(n).map { "$it new" }.text()).trimEnd('\n').lines()
            assertEquals(UnifiedDiff.MAX_LINES, lines.size)
            assertTrue(lines.last().endsWith(" more diff lines"), lines.last())
        }
    }

    @Test
    fun `the diff lines rebuild both sides`() {
        val random = Random(1)
        repeat(300) {
            // At most 4 lines a side, so one hunk always holds both files completely.
            val a = List(random.nextInt(1, 5)) { random.nextInt(3).toString() }
            val b = List(random.nextInt(1, 5)) { random.nextInt(3).toString() }
            if (a == b) return@repeat
            val body = UnifiedDiff.of("f", a.joinToString("\n"), b.joinToString("\n")).trimEnd('\n').lines().drop(3)
            assertEquals(a, body.filter { it[0] != '+' }.map { it.drop(1) }, "$a -> $b")
            assertEquals(b, body.filter { it[0] != '-' }.map { it.drop(1) }, "$a -> $b")
        }
    }

    @Test
    fun `local paths and user names are found, URLs and class names are not`() {
        for (leak in listOf("C:\\Users\\x", "D:/work/x", "/home/asha/x", "/tmp/cbomatic-1", "file:/x", "by asha.")) {
            assertTrue(LocalTraces.find(tree("f" to "ok\n$leak\n"), user = "asha").any { it.startsWith("f:2: ") }, leak)
        }
        val fine = "https://example.org/home/x urn:uuid:1 Lzoo/cases/Kt001; res/raw/tmp/x natasha"
        assertEquals(emptyList(), LocalTraces.find(tree("f" to fine), user = "asha"))
    }
}
