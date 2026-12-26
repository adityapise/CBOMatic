package dev.cbomatic.engine.runner

import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.ZoneOffset

/**
 * The one owner of the wall clock (A.3, §8.10): only this class calls `Instant.now()` and reads the system time zone.
 * Everything date-dependent (pin expiry, certificate expiry, rule `effective`, `CBM-W005`) uses [asOf], never the
 * clock. Tests pass a fixed [now] and [zone].
 */
public class RunClock(
    private val monotonic: () -> Long = { System.nanoTime() },
    private val zone: () -> ZoneId = { ZoneId.systemDefault() },
    private val now: () -> Instant = { Instant.now() },
) {
    /** Monotonic nanoseconds for `summary.json` durations (default mode only); never part of any result. */
    public fun nanos(): Long = monotonic()

    /** The run timestamp (default mode only, §8.10). */
    public fun instant(): Instant = now()

    /** Today's UTC date. */
    public fun today(): LocalDate = LocalDate.ofInstant(now(), ZoneOffset.UTC)

    /**
     * Today's date in the user's time zone: the output folder name (§8.1, Appendix I #21) and the disclaimer's run
     * date (default mode only). Never part of a `--reproducible` output.
     */
    public fun localToday(): LocalDate = LocalDate.ofInstant(now(), zone())

    /** The evaluation date: `--as-of` when given, else today's UTC date (Appendix I #15). */
    public fun asOf(option: LocalDate?): LocalDate = option ?: today()
}
