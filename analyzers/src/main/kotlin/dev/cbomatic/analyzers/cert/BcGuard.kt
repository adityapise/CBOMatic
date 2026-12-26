package dev.cbomatic.analyzers.cert

import java.io.IOException

/**
 * Runs a read through Bouncy Castle's low-level ASN.1 classes; null on bad input, whose exception messages are never
 * kept. These are the types those classes throw, some only when a decoded name or time is read, so the whole read
 * belongs in [block]. Every such read in this module goes through this one list.
 */
internal inline fun <T> bc(block: () -> T): T? = try {
    block()
} catch (_: IOException) {
    null
} catch (_: IllegalArgumentException) {
    null
} catch (_: IllegalStateException) {
    null
} catch (_: ClassCastException) {
    null
} catch (_: ArithmeticException) {
    null
} catch (_: IndexOutOfBoundsException) {
    null
}
