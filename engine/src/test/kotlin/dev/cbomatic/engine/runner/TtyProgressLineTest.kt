package dev.cbomatic.engine.runner

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class TtyProgressLineTest {
    @Test
    fun `nothing is written when stderr is not a terminal`() {
        val out = StringBuilder()
        val p = TtyProgressLine(isTty = false) { out.append(it) }
        p.progress("analyze", 1, 3)
        p.finish()
        assertEquals("", out.toString())
    }

    @Test
    fun `on a TTY one line is redrawn in place and cleared, never a line break`() {
        val out = StringBuilder()
        val p = TtyProgressLine(isTty = true) { out.append(it) }
        p.progress("analyze", 10, 12)
        p.progress("analyze", 11, 12)
        p.progress("write", 0, 1)
        p.finish()
        val s = out.toString()
        assertFalse(s.contains('\n'))
        assertTrue(s.startsWith("\rAnalysing 10/12 units…\rAnalysing 11/12 units…\rWriting outputs…"), s)
        assertTrue(s.endsWith("\r"), s)
    }

    @Test
    fun `protocol lines are parsed strictly`() {
        assertEquals(Triple("analyze", 2, 7), ProgressSink.parse("PROGRESS analyze 2 7"))
        assertNull(ProgressSink.parse("PROGRESS analyze two 7"))
        assertNull(ProgressSink.parse("LOG PROGRESS analyze 2 7"))
        assertNull(TtyProgressLine.text("unknown", 1, 1))
    }
}
