package dev.cbomatic.engine.knowledge

import dev.cbomatic.api.CbomaticInternalException
import java.time.LocalDate
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/** A.12 / §7.4 (P11b): the pin-db header gives the snapshot date for `ToolInfo.pinDbDate`. */
class PinDbHeaderTest {
    @Test
    fun `the first line gives the snapshot date and counts`() {
        val text = """{"pindb":1,"snapshotDate":"2026-12-19","sources":[],"records":8310,"skipped":15}""" + "\n{\"spkiSha256b64\":\"x\"}\n"
        assertEquals(PinDbHeader(LocalDate.of(2026, 12, 19), 8310, 15), PinDbHeader.read(text.byteInputStream()))
    }

    @Test
    fun `a broken or unknown header is internal error CBM-E000`() {
        listOf("", "not json", """{"pindb":2,"snapshotDate":"2026-12-19","records":1,"skipped":0}""", """{"pindb":1,"snapshotDate":"19.12.2026","records":1,"skipped":0}""").forEach {
            assertEquals("CBM-E000", assertFailsWith<CbomaticInternalException> { PinDbHeader.read(it.byteInputStream()) }.code)
        }
    }
}
