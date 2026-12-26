package dev.cbomatic.cli

import dev.cbomatic.engine.runner.RunClock
import java.nio.file.Path
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir

/** `--as-of` (A.3, Appendix I #15): default today in UTC from RunClock; required with `--reproducible` (CBM-E012). */
class AsOfTest {
    @TempDir
    lateinit var dir: Path

    @Test
    fun `--reproducible without --as-of is CBM-E012 exit 2`() {
        val (code, rec, plan) = CliFx.plan(dir, "scan", "app.apk", "--reproducible")
        assertEquals(2, code)
        assertNull(plan)
        assertTrue(rec.errText.startsWith("CBM-E012 - an option or its value is not valid: --reproducible: needs --as-of"), rec.errText)
    }

    @Test
    fun `--as-of with --reproducible is taken as given`() {
        val plan = CliFx.plan(dir, "scan", "app.apk", "--reproducible", "--as-of", "2027-04-16").third
        assertEquals(LocalDate.parse("2027-04-16"), plan?.asOf)
        assertEquals("true", plan?.effectiveOptions?.get("reproducible"))
    }

    @Test
    fun `--as-of alone is allowed`() {
        assertEquals(LocalDate.parse("2026-01-31"), CliFx.plan(dir, "scan", "app.apk", "--as-of", "2026-01-31").third?.asOf)
    }

    @Test
    fun `default is today's UTC date from RunClock, not the local date`() {
        // 2027-04-16 23:30 UTC is already 2027-04-17 in Kolkata: the evaluation date stays the UTC date.
        val clock = RunClock({ 0L }, { ZoneId.of("Asia/Kolkata") }, { Instant.parse("2027-04-16T23:30:00Z") })
        var asOf: LocalDate? = null
        val code = Cli(CliFx.Recorded().console, clock, dir, { null }, ScanExecutor { p ->
            asOf = p.asOf
            0
        }).run(arrayOf("scan", "app.apk"))
        assertEquals(0, code)
        assertEquals(LocalDate.parse("2027-04-16"), asOf)
        assertEquals(LocalDate.parse("2027-04-17"), clock.localToday())
    }

    @Test
    fun `bad dates are CBM-E012`() {
        for (bad in listOf("16-04-2027", "2027-4-16", "2027-02-30", "2027-04-16T00:00:00Z", "today")) {
            val (code, rec, _) = CliFx.plan(dir, "scan", "app.apk", "--as-of", bad)
            assertEquals(2, code, bad)
            assertTrue(rec.errText.startsWith("CBM-E012 - an option or its value is not valid: --as-of: must be a date YYYY-MM-DD"), rec.errText)
        }
    }
}
