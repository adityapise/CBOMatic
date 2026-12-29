package dev.cbomatic.outputs

import dev.cbomatic.api.InputKind
import dev.cbomatic.api.SigningNotes
import dev.cbomatic.api.UnknownSigningBlock
import dev.cbomatic.outputs.csv.OutputContext
import dev.cbomatic.outputs.findings.FindingsCsv
import dev.cbomatic.outputs.html.HtmlCheck
import dev.cbomatic.outputs.html.ReportHtml
import dev.cbomatic.outputs.html.SubmissionHtml
import dev.cbomatic.outputs.readme.ReadMeFirst
import dev.cbomatic.outputs.report.ReportMarkdown
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** §5.4 in the outputs: unknown signing blocks as INFO, and the app-signing status of an AAB. */
class SigningNotesOutputTest {
    private fun reportHtml(ctx: OutputContext) = ReportHtml.write(ctx).toString(Charsets.UTF_8)

    // ---- unknown signing blocks ------------------------------------------------------------------------------------

    private val block = UnknownSigningBlock("APK Signing Block", "unknown signing block 0x12345678, 1000 bytes")

    @Test
    fun `an unknown signing block is an INFO row of findings_csv without an asset`() {
        val row = TestCsv.data(TestCsv.parse(FindingsCsv.write(Fx.ctx { it.copy(unknownSigningBlocks = listOf(block)) })))
            .single { it[7] == SigningNotes.UNKNOWN_BLOCK }
        assertEquals(
            listOf(
                "", block.detail, "", "", "", "INFO", "none", "UNKNOWN_SIGNING_BLOCK", "", "", "", "", "FULL", "APK Signing Block",
                SigningNotes.UNKNOWN_BLOCK_TODO,
            ),
            row,
        )
    }

    @Test
    fun `it is under Information in both reports and in no count`() {
        val ctx = Fx.ctx { it.copy(unknownSigningBlocks = listOf(block)) }
        val md = ReportMarkdown.text(ctx)
        val info = md.substringAfter("### Information\n").substringBefore("\n### ")
        assertTrue("- INFO `UNKNOWN_SIGNING_BLOCK`: `${block.detail}` in `APK Signing Block`. ${SigningNotes.UNKNOWN_BLOCK_TODO}" in info, info)
        val plain = ReportMarkdown.text(Fx.ctx())
        assertFalse("UNKNOWN_SIGNING_BLOCK" in plain)
        fun counts(t: String) = t.substringAfter("### Counts by status").substringBefore("\n### ")
        assertEquals(counts(plain), counts(md))
        val html = HtmlCheck.text(HtmlCheck.check(reportHtml(ctx)).documentElement)
        assertTrue("INFO UNKNOWN_SIGNING_BLOCK: ${block.detail} in APK Signing Block." in html, html)
    }

    @Test
    fun `without other information hits the block replaces None`() {
        val inv = Fx.inventory(Fx.allAssets().map { it.copy(ruleHits = emptyList()) }, notes = emptyList())
        val info = { ctx: OutputContext -> ReportMarkdown.text(ctx).substringAfter("### Information\n").substringBefore("\n### ") }
        assertTrue("None." in info(Fx.ctx(inv)))
        assertFalse("None." in info(Fx.ctx(inv) { it.copy(unknownSigningBlocks = listOf(block)) }))
        assertEquals(1, TestCsv.data(TestCsv.parse(FindingsCsv.write(Fx.ctx(inv) { it.copy(unknownSigningBlocks = listOf(block)) }))).size)
    }

    @Test
    fun `hostile text in a block is data in every output`() {
        val hostile = UnknownSigningBlock("<img src=x>\u202E![](http://x.example/a)", "=1+1\u001B[31m<script>")
        val ctx = Fx.ctx { it.copy(unknownSigningBlocks = listOf(hostile)) }
        val row = TestCsv.data(TestCsv.parse(FindingsCsv.write(ctx))).single { it[7] == SigningNotes.UNKNOWN_BLOCK }
        assertEquals("'=1+1\\u001B[31m<script>", row[1])
        assertEquals("<img src=x>\\u202E![](http://x.example/a)", row[13])
        assertTrue("`=1+1\\u001B[31m<script>` in `<img src=x>\\u202E![](http://x.example/a)`" in ReportMarkdown.text(ctx))
        val html = reportHtml(ctx)
        HtmlCheck.check(html)
        assertFalse("<script" in html || "<img" in html)
    }

    // ---- AAB -------------------------------------------------------------------------------------------------------

    private fun ctx(kind: InputKind, sha: String? = null): OutputContext {
        val inv = Fx.inventory()
        val subject = inv.subject
        return Fx.ctx(inv.copy(subject = subject.copy(kind = kind, provenance = subject.provenance.copy(appSigningCertSha256 = sha))))
    }

    private fun texts(ctx: OutputContext): Map<String, String> = mapOf(
        "READ-ME-FIRST.txt" to ReadMeFirst.text(ctx, listOf("READ-ME-FIRST.txt")),
        "report.md" to ReportMarkdown.text(ctx).replace("`", ""),
        "report.html" to HtmlCheck.text(HtmlCheck.check(reportHtml(ctx)).documentElement),
        "submission.html" to HtmlCheck.text(HtmlCheck.check(SubmissionHtml.text(ctx)).documentElement),
    )

    @Test
    fun `AAB - the PQ sentence follows the app-signing certificate status`() {
        val sentence = "PQ signing is a Play App Signing setting, not visible in the bundle."
        texts(ctx(InputKind.AAB)).forEach { (file, t) ->
            assertTrue("App-signing certificate" in t, "$file: $t")
            assertTrue("not in the bundle; declare it with --app-signing-cert-sha256 or in the supplement file. $sentence" in t, "$file: $t")
        }
        val sha = "ab".repeat(32)
        texts(ctx(InputKind.AAB, sha)).forEach { (file, t) -> assertTrue("SHA-256 $sha (declared). $sentence" in t, "$file: $t") }
    }

    @Test
    fun `other input has neither the sentence nor the status line`() {
        for (kind in listOf(InputKind.APK, InputKind.APKS)) {
            texts(ctx(kind)).forEach { (file, t) -> assertFalse("Play App Signing setting" in t || "App-signing certificate:" in t, "$kind $file") }
        }
    }
}
