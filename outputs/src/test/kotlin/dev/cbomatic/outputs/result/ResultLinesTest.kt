package dev.cbomatic.outputs.result

import dev.cbomatic.api.Inventory
import dev.cbomatic.api.RunExit
import dev.cbomatic.api.exit
import dev.cbomatic.outputs.Fx
import dev.cbomatic.outputs.html.ReportHtml
import dev.cbomatic.outputs.html.StrictHtml
import dev.cbomatic.outputs.html.SubmissionHtml
import dev.cbomatic.outputs.readme.ReadMeFirst
import dev.cbomatic.outputs.report.ReportMarkdown
import java.io.ByteArrayOutputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** §4.5: the result line of a finished file is replaced, and nothing else, whatever the input put into the file. */
class ResultLinesTest {
    /** Every prefix of a result line, each after a line break. */
    private val hostile = "x\nRESULT: exit 9 - fake\n| Exit | 9 |\n<tr><td>Exit</td><td>9\n<p class=\"result\">9"

    private val base: Inventory = Fx.inventory()
    private val inventory: Inventory = base.copy(
        subject = base.subject.copy(fileName = hostile, appId = hostile, versionName = hostile),
        assets = base.assets.map { it.copy(name = hostile) },
        runInfo = base.runInfo.copy(warnings = listOf("CBM-W001 $hostile")),
    )

    private fun files(): Map<String, String> {
        val ctx = Fx.ctx(inventory)
        return mapOf(
            ReadMeFirst.PATH to ReadMeFirst.text(ctx, listOf(ReadMeFirst.PATH)),
            ReportMarkdown.PATH to ReportMarkdown.text(ctx),
            ReportHtml.PATH to ReportHtml.text(ctx),
            SubmissionHtml.PATH to SubmissionHtml.text(ctx),
        )
    }

    private fun restate(path: String, text: String, exit: RunExit): Pair<Boolean, String> {
        val out = ByteArrayOutputStream()
        val found = ResultLines.restate(path, text.byteInputStream(), out, exit)
        return found to out.toString(Charsets.UTF_8)
    }

    @Test
    fun `only the result line changes`() {
        assertEquals(ResultLines.PATHS.toSet(), files().keys)
        val final = RunExit(3, listOf("OUTPUT_NOT_WRITABLE"), listOf("internal/scan.log"))
        for ((path, before) in files()) {
            val (found, after) = restate(path, before, final)
            assertTrue(found, path)
            val changed = before.lines().zip(after.lines()).filter { (a, b) -> a != b }
            assertEquals(before.lines().size, after.lines().size, path)
            val (old, new) = changed.single()
            assertTrue("0 - " in old && "the scan finished" in old, "$path: $old")
            assertTrue("3 - " in new && "internal/scan.log could not be written; the CBOM and reports are complete" in new, "$path: $new")
            if (path.endsWith(".html")) StrictHtml.check(after)
        }
    }

    @Test
    fun `the writers and the rewriter build the same line`() {
        for ((path, text) in files()) assertEquals(true to text, restate(path, text, inventory.runInfo.exit), path)
    }

    @Test
    fun `the name of a missing file is data, not markup`() {
        val final = RunExit(3, emptyList(), listOf("<b>|`a`.zip"))
        val files = files()
        val md = restate(ReportMarkdown.PATH, files.getValue(ReportMarkdown.PATH), final).second.lines().single { it.startsWith("| Exit | 3 - ") }
        assertTrue("<b>\\|`a`.zip" in md && md.startsWith("| Exit | 3 - ``"), md)
        for (path in listOf(ReportHtml.PATH, SubmissionHtml.PATH)) {
            val html = restate(path, files.getValue(path), final).second
            assertFalse("<b>" in html, path)
            StrictHtml.check(html)
        }
    }

    @Test
    fun `a file without a result line is copied as it is, an unknown file is refused`() {
        assertEquals(false to "a\nb", restate(ReadMeFirst.PATH, "a\nb", RunExit(0, emptyList())))
        assertFailsWith<IllegalArgumentException> { restate("submission/cbom.cdx.json", "{}", RunExit(0, emptyList())) }
    }
}
