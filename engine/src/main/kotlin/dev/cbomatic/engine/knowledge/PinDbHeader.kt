package dev.cbomatic.engine.knowledge

import dev.cbomatic.api.CbomaticInternalException
import java.io.InputStream
import java.time.LocalDate
import java.time.format.DateTimeParseException
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * Header line of the bundled pin-db (A.12): snapshot date, record and skipped counts. [snapshotDate] goes into
 * `ToolInfo.pinDbDate` (printed in every output, §7.4) and feeds `CBM-W005` against `--as-of` (P16a). The file itself
 * ships with the analyzers (`cbomatic/pindb/pindb.jsonl`); only its first line is read here.
 */
public data class PinDbHeader(val snapshotDate: LocalDate, val records: Int, val skipped: Int) {
    public companion object {
        public const val RESOURCE: String = "cbomatic/pindb/pindb.jsonl"
        private const val FORMAT = 1

        /** The header of the pin-db on [loader]'s class path, or null when it is not there (emergency cut E-1). */
        public fun fromClasspath(loader: ClassLoader = PinDbHeader::class.java.classLoader): PinDbHeader? =
            loader.getResourceAsStream(RESOURCE)?.use { read(it) }

        /** Reads the first line only; a broken bundled header is internal error `CBM-E000`. */
        public fun read(input: InputStream): PinDbHeader {
            val line = input.bufferedReader(Charsets.UTF_8).readLine() ?: throw CbomaticInternalException(E000, "empty pin-db")
            return try {
                val o = Json.parseToJsonElement(line).jsonObject
                if (o["pindb"]?.jsonPrimitive?.intOrNull != FORMAT) throw CbomaticInternalException(E000, "unsupported pin-db format")
                PinDbHeader(
                    LocalDate.parse(o.getValue("snapshotDate").jsonPrimitive.content),
                    o.getValue("records").jsonPrimitive.content.toInt(),
                    o.getValue("skipped").jsonPrimitive.content.toInt(),
                )
            } catch (_: SerializationException) {
                throw CbomaticInternalException(E000, "malformed pin-db header")
            } catch (_: IllegalArgumentException) {
                throw CbomaticInternalException(E000, "malformed pin-db header")
            } catch (_: NoSuchElementException) {
                throw CbomaticInternalException(E000, "malformed pin-db header")
            } catch (_: DateTimeParseException) {
                throw CbomaticInternalException(E000, "malformed pin-db header")
            }
        }

        private const val E000 = "CBM-E000"
    }
}
