package dev.cbomatic.engine.policy

import dev.cbomatic.engine.knowledge.PinDbHeader
import dev.cbomatic.engine.runner.RunClock
import java.time.Instant
import java.time.LocalDate
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** CBM-W005 (§7.4, A.3): decided by the --as-of date, never by the wall clock. */
class FreshnessTest {
    private val pinDb = LocalDate.parse("2026-12-19")

    private fun w005(asOf: LocalDate) = Fx.run(emptyList(), asOf = asOf, pinDbDate = pinDb).warnings.filter { it.startsWith("CBM-W005") }

    @Test
    fun `same input, two as-of dates - the pin-db warning only for the later one`() {
        assertTrue(w005(LocalDate.parse("2027-04-16")).isEmpty())
        val later = w005(LocalDate.parse("2027-07-01"))
        assertEquals(1, later.size)
        assertTrue(later.single().contains("Pin-db snapshot 2026-12-19"), later.toString())
    }

    @Test
    fun `the limit is 180 days from defaults yaml - day 180 is fine, day 181 warns`() {
        assertEquals(180, Fx.defaults.pinDbMaxAgeDays)
        assertTrue(w005(pinDb.plusDays(180)).isEmpty())
        assertEquals(1, w005(pinDb.plusDays(181)).size)
    }

    @Test
    fun `a pack past its reviewBy warns at the as-of date`() {
        assertTrue(Fx.run(emptyList(), asOf = LocalDate.parse("2027-10-16")).warnings.none { it.startsWith("CBM-W005") })
        val w = Fx.run(emptyList(), asOf = LocalDate.parse("2027-10-17")).warnings.filter { it.startsWith("CBM-W005") }
        assertTrue(w.single().contains("past its review date 2027-10-16"), w.toString())
    }

    @Test
    fun `the pin-db date comes from the pin-db header`() {
        val header = PinDbHeader.read("{\"pindb\":1,\"snapshotDate\":\"2026-12-19\",\"records\":3,\"skipped\":0}\n".byteInputStream())
        assertEquals(pinDb, Freshness.pinDbDate(header))
        assertEquals(null, Freshness.pinDbDate(null))
    }

    @Test
    fun `no pin-db - only the pack is checked`() {
        assertTrue(Freshness.warnings(LocalDate.parse("2030-01-01"), null, Fx.pack.ref.copy(reviewBy = LocalDate.parse("2031-01-01")), 180).isEmpty())
    }

    @Test
    fun `the run clock gives as-of when set, else today in UTC from its own clock`() {
        val clock = RunClock { Instant.parse("2027-02-28T23:30:00Z") }
        assertEquals(LocalDate.parse("2027-02-28"), clock.asOf(null))
        assertEquals(LocalDate.parse("2026-01-01"), clock.asOf(LocalDate.parse("2026-01-01")))
    }
}
