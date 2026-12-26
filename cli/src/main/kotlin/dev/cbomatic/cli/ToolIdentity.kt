package dev.cbomatic.cli

import dev.cbomatic.api.CbomaticInternalException
import dev.cbomatic.api.PackRef
import dev.cbomatic.api.ToolInfo
import dev.cbomatic.engine.knowledge.PinDbHeader
import dev.cbomatic.engine.normalise.Registry
import java.time.LocalDate
import java.time.OffsetDateTime
import java.time.ZoneOffset
import java.time.format.DateTimeParseException
import java.util.Properties

/**
 * The tool's own identity: version (from the build's `cbomatic/tool.properties`), the bundled pin-db snapshot date and
 * the vendored CycloneDX registry date (§7.4, A.6 `version`). A missing bundled file is a packaging bug: `CBM-E000`.
 */
public object ToolIdentity {
    public const val RESOURCE: String = "/cbomatic/tool.properties"
    public const val IDENTITY_SCHEME: Int = 1

    /** The tool version, e.g. `0.1.0` (`0.1.0-dev` in local builds). */
    public val version: String by lazy {
        val props = Properties()
        ToolIdentity::class.java.getResourceAsStream(RESOURCE)?.use { props.load(it.reader(Charsets.UTF_8)) }
            ?: throw CbomaticInternalException(ErrorCatalogue.E000, "tool.properties missing")
        props.getProperty("version") ?: throw CbomaticInternalException(ErrorCatalogue.E000, "tool version missing")
    }

    /** Pin-db snapshot date; null when the pin-db is not bundled (emergency cut E-1). */
    public val pinDbDate: LocalDate? by lazy { PinDbHeader.fromClasspath(ToolIdentity::class.java.classLoader)?.snapshotDate }

    /** `lastUpdated` of the vendored `cryptography-defs` registry, as a date. */
    public val registryDate: LocalDate by lazy {
        val text = Registry.bundled().lastUpdated
        try {
            OffsetDateTime.parse(text).withOffsetSameInstant(ZoneOffset.UTC).toLocalDate()
        } catch (_: DateTimeParseException) {
            try {
                LocalDate.parse(text)
            } catch (_: DateTimeParseException) {
                throw CbomaticInternalException(ErrorCatalogue.E000, "registry date unreadable")
            }
        }
    }

    /** [ToolInfo] for a scan with [pack]; the pin-db date falls back to the registry date only when no pin-db ships. */
    public fun toolInfo(pack: PackRef): ToolInfo = ToolInfo(version, null, pack, pinDbDate ?: registryDate, registryDate, IDENTITY_SCHEME)
}
