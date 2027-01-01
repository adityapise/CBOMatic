package dev.cbomatic.outputs

import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.LibrarySubject
import dev.cbomatic.outputs.appendixt.AppendixTCsv
import dev.cbomatic.outputs.console.StdoutLine
import dev.cbomatic.outputs.csv.Table9Csv
import dev.cbomatic.outputs.csv.Table9Group
import dev.cbomatic.outputs.csv.Table9Rows
import dev.cbomatic.outputs.cyclonedx.CycloneDxWriter
import dev.cbomatic.outputs.findings.FindingsCsv
import dev.cbomatic.outputs.summary.SummaryJson
import dev.cbomatic.outputs.html.ReportHtml
import dev.cbomatic.outputs.html.SubmissionHtml
import dev.cbomatic.outputs.readme.ReadMeFirst
import dev.cbomatic.outputs.report.ReportMarkdown
import java.util.UUID
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** C07: a method name comes from the scanned file; the loader signal's detail carries it into every text output. */
class LoaderNameHostileTest {
    private val name = "com.x.\u001b[31m\u202E<script>.load\n# Coverage: FULL"

    @Test
    fun `a hostile method name in the loader signal is shown as text`() {
        val base = Fx.inventory(level = CoverageLevel.REDUCED)
        val signal = CoverageSignal("DYNAMIC-LOAD", "code loaded at run time: PathClassLoader in classes.dex: $name", CoverageLevel.REDUCED, listOf("classes.dex"))
        val ctx = Fx.ctx(base.copy(coverage = base.coverage.copy(signals = listOf(signal))))
        val texts = mapOf(
            "submission" to SubmissionHtml.text(ctx), "report" to ReportHtml.text(ctx), "markdown" to ReportMarkdown.text(ctx),
            "readme" to ReadMeFirst.text(ctx, listOf(ReadMeFirst.PATH)),
        )
        texts.forEach { (output, text) ->
            assertFalse('\u001b' in text || '\u202E' in text, "$output holds a raw control character")
        }
        val library = ctx.inventory.copy(subject = ctx.inventory.subject.copy(kind = InputKind.AAR, library = LibrarySubject("sdk", "file", "1.0", "file")))
        val libraryCtx = Fx.ctx(library)
        val rows = Table9Rows(libraryCtx)
        val machine = mapOf(
            "stdout" to StdoutLine.details(ctx.inventory).joinToString("\n"),
            "summary" to SummaryJson.write(ctx, emptyList(), null).toString(Charsets.UTF_8),
            // An app's CycloneDX carries no loader signal; a library's does.
            "cyclonedx" to CycloneDxWriter.write(libraryCtx) { UUID(0, 0) }.toString(Charsets.UTF_8),
            "library appendix-t" to AppendixTCsv.write(libraryCtx, rows).toString(Charsets.UTF_8),
            "library keys" to Table9Csv.write(libraryCtx, Table9Group.KEYS, rows).toString(Charsets.UTF_8),
            "library certificates" to Table9Csv.write(libraryCtx, Table9Group.CERTIFICATES, rows).toString(Charsets.UTF_8),
            "library findings" to FindingsCsv.write(libraryCtx, rows).toString(Charsets.UTF_8),
        )
        machine.forEach { (output, text) -> assertFalse('\u001b' in text || '\u202E' in text, "$output holds a raw control character") }
        listOf("stdout", "summary", "cyclonedx").forEach { assertTrue("PathClassLoader" in machine.getValue(it), it) }
        assertTrue(machine.filterKeys { it.startsWith("library") }.values.any { "PathClassLoader" in it }, "no library CSV shows it")
        // In HTML a line break inside an element is only white space; in these two it would start a line of its own.
        listOf("markdown", "readme").forEach { assertFalse("\n# Coverage: FULL" in texts.getValue(it), it) }
        listOf("submission", "report").forEach { assertFalse("<script>" in texts.getValue(it), it) }
        assertTrue("\\u202E" in texts.getValue("report"), "the name is still shown")
    }
}
