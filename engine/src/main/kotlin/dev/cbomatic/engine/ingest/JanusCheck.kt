package dev.cbomatic.engine.ingest

import dev.cbomatic.api.Confidence
import dev.cbomatic.api.InputFact
import dev.cbomatic.api.Location
import dev.cbomatic.api.Usage

/**
 * Janus (CVE-2017-13156; cut item 6): a file that starts with the DEX magic `dex\n`. Kept alone so it can be
 * removed without touching the duplicate-entry and local-header checks (§4.6).
 */
public object JanusCheck {
    private val DEX_MAGIC = byteArrayOf(0x64, 0x65, 0x78, 0x0A)
    public const val RULE: String = "FIND-JANUS-POLYGLOT"

    public fun isPolyglot(firstBytes: ByteArray): Boolean = firstBytes.size >= DEX_MAGIC.size && firstBytes.copyOf(DEX_MAGIC.size).contentEquals(DEX_MAGIC)

    /** The raw finding for [RULE]; the policy turns it into the CRITICAL rule hit. */
    public fun finding(fileName: String): InputFact =
        InputFact(Location(fileName, null, 0), null, Usage.CONFIG, Confidence.HIGH, "ingest", "JANUS", "file starts with the DEX magic")
}
