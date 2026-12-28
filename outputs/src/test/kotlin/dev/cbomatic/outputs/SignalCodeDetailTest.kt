package dev.cbomatic.outputs

import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.outputs.html.SubmissionHtml
import dev.cbomatic.outputs.readme.ReadMeFirst
import dev.cbomatic.outputs.report.ReportMarkdown
import kotlin.test.Test
import kotlin.test.assertTrue

/** C14: a coverage signal whose detail is only a code is printed with the code's meaning. */
class SignalCodeDetailTest {
    @Test
    fun `a limit code in a signal detail comes with its meaning`() {
        val base = Fx.inventory(level = CoverageLevel.REDUCED)
        val signal = CoverageSignal("LIMIT-HIT", "LIMIT-ENTRY", CoverageLevel.REDUCED, listOf("lib/a.so"))
        val ctx = Fx.ctx(base.copy(coverage = base.coverage.copy(signals = listOf(signal))))
        val expected = "LIMIT-ENTRY - a file inside the app is larger than the limit and was not scanned"
        for (text in listOf(SubmissionHtml.text(ctx), ReportMarkdown.text(ctx), ReadMeFirst.text(ctx, listOf("READ-ME-FIRST.txt")))) {
            assertTrue(expected in text, text.take(2000))
        }
    }

    @Test
    fun `notes never push a signal that lowers coverage off a short list`() {
        val base = Fx.inventory(level = CoverageLevel.MINIMAL)
        val notes = (10..29).map { CoverageSignal("CERT-NOTE-$it", "note", null, emptyList()) }
        val strong = listOf(
            CoverageSignal("PROTECTOR-X", "packed", CoverageLevel.REDUCED, emptyList()),
            CoverageSignal("SCAN-ABORTED", "cut short", CoverageLevel.MINIMAL, emptyList()),
        )
        val ctx = Fx.ctx(base.copy(coverage = base.coverage.copy(signals = notes + strong)))
        for (text in listOf(SubmissionHtml.text(ctx), ReadMeFirst.text(ctx, listOf("READ-ME-FIRST.txt")))) {
            // The list only: the SBI part of submission.html names every code.
            fun listed(code: String) = Regex("$code(</code>)?: ").containsMatchIn(text)
            assertTrue(listed("PROTECTOR-X") && listed("SCAN-ABORTED"), text.take(3000))
            assertTrue(listed("CERT-NOTE-10") && !listed("CERT-NOTE-29"), text.take(3000))
        }
        assertTrue("more; the vendor's report lists all)" in SubmissionHtml.text(ctx).replace("&#39;", "'"))
    }
}
