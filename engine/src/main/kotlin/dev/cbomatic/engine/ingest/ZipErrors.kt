package dev.cbomatic.engine.ingest

import java.io.IOException

/**
 * The input cannot be scanned: [code] is a `CBM-E` code (exit 2, §9.2) and [detail] the A.19 check name
 * (e.g. `ZIP-PREAMBLE`). No path or input content is in the message.
 */
public class IngestException(public val code: String, public val detail: String, message: String) : RuntimeException("$code $detail: $message")

/** Reading an entry went over an inflation limit (§4.7); the unit is discarded with `BUDGET_EXCEEDED`. */
public class ZipLimitException(public val code: String, public val entry: String) : IOException("$code $entry")

/** An entry's data does not match its central-directory record (CRC, size, data descriptor); the unit fails. */
public class ZipEntryCorruptException(public val code: String, public val entry: String) : IOException("$code $entry")

/** Stable codes for ingest decisions (A.19, §9.2). */
public object IngestCodes {
    public const val IPA: String = "CBM-E001"
    public const val AAR_JAR: String = "CBM-E002"
    public const val XAPK: String = "CBM-E003"
    public const val ENCRYPTED: String = "CBM-E004"
    public const val NOT_INSTALLABLE: String = "CBM-E005"
    public const val MISSING: String = "CBM-E007"
    public const val UNKNOWN: String = "CBM-E008"

    /** The files of an installed split set are not one installed app (§4.6). */
    public const val SPLIT_SET: String = "CBM-E016"
    public const val SPLITS_MISSING: String = "CBM-W007"
    public const val FORCED_WARNING: String = "CBM-W008"

    public const val ANOMALOUS: String = "ANOMALOUS-INPUT"
    public const val LIMIT_HIT: String = "LIMIT-HIT"
    public const val LIMIT_ENTRIES: String = "LIMIT-ENTRIES"
}
