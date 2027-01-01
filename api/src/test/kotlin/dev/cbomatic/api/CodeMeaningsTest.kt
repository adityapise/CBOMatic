package dev.cbomatic.api

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** The one table of meanings (§4.5): complete, short and plain. `ErrorCatalogueTest` checks that no source uses a code outside it. */
class CodeMeaningsTest {
    @Test
    fun `every exit code, E code and W code has a meaning`() {
        assertEquals((0..5).toList(), CodeMeanings.exitCodes)
        assertEquals((0..16).map { "CBM-E%03d".format(it) } + (1..12).map { "CBM-W%03d".format(it) }, CodeMeanings.codes.keys.toList())
        val texts = CodeMeanings.exitCodes.map { RunExit(it, emptyList()).meaning } + CodeMeanings.codes.values
        for (m in texts) {
            assertTrue(m.meaning.isNotBlank() && !m.meaning.endsWith('.'), m.meaning)
            assertTrue(m.whatToDo?.endsWith('.') ?: true, m.text)
            assertTrue(m.text.length <= MAX_LENGTH, "too long: ${m.text}")
            assertFalse(BANNED.containsMatchIn(m.text), m.text)
        }
        assertEquals(texts.size, texts.map { it.meaning }.toSet().size, "each meaning is its own")
    }

    @Test
    fun `the second table is short, plain and apart from the CBM list`() {
        assertTrue(CodeMeanings.other.keys.none { it.startsWith("CBM-") })
        for (m in CodeMeanings.other.values) {
            assertTrue(m.meaning.isNotBlank() && !m.meaning.endsWith('.'), m.meaning)
            assertTrue(m.whatToDo?.endsWith('.') ?: true, m.text)
            assertTrue(m.text.length <= MAX_LENGTH, "too long: ${m.text}")
            assertFalse(BANNED.containsMatchIn(m.text) || Regex("(?i)\\bsafe\\b").containsMatchIn(m.text), m.text)
        }
        assertEquals(CodeMeanings.other.size, CodeMeanings.other.values.map { it.meaning }.toSet().size, "each meaning is its own")
        assertEquals(emptySet(), CodeMeanings.notListed - CodeMeanings.other.keys)
    }

    @Test
    fun `lines put the detail between the meaning and what to do`() {
        assertEquals("CBM-E004 - the app file is encrypted. Pass the unencrypted build.", CodeMeanings.line("CBM-E004"))
        assertEquals("CBM-E004 - the app file is encrypted: ZIP-X. Pass the unencrypted build.", CodeMeanings.line("CBM-E004", "ZIP-X."))
        assertEquals("CBM-E004 - the app file is encrypted: \ta.apk. Pass the unencrypted build.", CodeMeanings.line("CBM-E004", "\ta.apk"), "a file name is not trimmed")
        assertEquals("CBM-E004 - the app file is encrypted. Pass the unencrypted build.", CodeMeanings.line("CBM-E004", ""))
        assertEquals("CBM-E004 - the app file is encrypted", CodeMeanings.labelled("CBM-E004"))
        assertEquals("ASSET-CAP - ${CodeMeanings.of("ASSET-CAP").meaning}", CodeMeanings.labelled("ASSET-CAP"))
        assertEquals("NOT-A-CODE", CodeMeanings.labelled("NOT-A-CODE"))
    }

    @Test
    fun `file names that are digits never change the marks of other names`() {
        val text = "the app file holds pay-sdk.jar, 0 and 1."
        assertEquals("the library file holds pay-sdk.jar, 0 and 1.", CodeMeanings.forLibrary(text, listOf("0", "1", "pay-sdk.jar")))
    }

    @Test
    fun `an exit names the level, the worst severity and an accepted partial scan`() {
        assertEquals(
            "exit 5 - coverage too low: the scanner could read too little of the app's code to trust the result (MINIMAL). Results are incomplete; see Coverage.",
            RunExit(5, listOf("COVERAGE_MINIMAL")).text,
        )
        assertTrue("(worst: HIGH)" in RunExit(1, listOf("FAIL_ON_HIGH")).line)
        assertTrue(RunExit(0, listOf("PARTIAL")).line.endsWith("some parts of the app were not scanned, which --allow-partial accepts"))
        assertFalse("--allow-partial" in RunExit(4, listOf("PARTIAL")).line)
    }

    @Test
    fun `files missing after a finished scan are the reason of exit 3`() {
        assertEquals("exit 3 - internal/scan.log could not be written; the CBOM and reports are complete", RunExit(3, listOf("X"), listOf("internal/scan.log")).line)
        val partial = RunExit(3, listOf("PARTIAL", "X"), listOf("a.zip", "internal/scan.log")).line
        assertEquals("exit 3 - a.zip and internal/scan.log could not be written; the other files were written, but the scan is partial; see Coverage", partial)
    }

    private companion object {
        const val MAX_LENGTH = 200
        val BANNED = Regex("(?i)quantum-safe|compliant|certified|approved")
    }
}
