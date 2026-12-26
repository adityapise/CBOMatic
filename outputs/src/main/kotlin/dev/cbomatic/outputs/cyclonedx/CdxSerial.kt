package dev.cbomatic.outputs.cyclonedx

import dev.cbomatic.api.Hashing
import dev.cbomatic.api.Inventory
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.SortedMap
import java.util.UUID
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * CycloneDX `serialNumber` (DESIGN §8.10, A.8): `urn:uuid:<random v4>` by default; with `--reproducible` the UUID v5 of
 * `"<artefactSha256>|<toolVersion>|<packId>@<packVersion>|<optionsHash>|<supplementSha256 or ->"` in the CBOMatic
 * namespace.
 */
public object CdxSerial {
    private const val URN = "urn:uuid:"
    private const val VERSION_5 = 0x50
    private const val VERSION_MASK = 0x0f
    private const val VARIANT_RFC4122 = 0x80
    private const val VARIANT_MASK = 0x3f
    private const val VERSION_BYTE = 6
    private const val VARIANT_BYTE = 8
    private const val UUID_BYTES = 16
    private const val NO_SUPPLEMENT = "-"

    /** RFC 4122 namespace for URLs (`6ba7b811-9dad-11d1-80b4-00c04fd430c8`). */
    public val URL_NAMESPACE: UUID = UUID.fromString("6ba7b811-9dad-11d1-80b4-00c04fd430c8")

    /** The CBOMatic serial namespace: `UUIDv5(URL namespace, "urn:cbomatic:serial")`, computed once (A.8). */
    public val NAMESPACE: UUID = v5(URL_NAMESPACE, "urn:cbomatic:serial")

    /**
     * Options excluded from the options hash (A.8): output-only and run-control flags. Everything else in the effective
     * options counts, including `as-of` and the product flags (`supplier`, `author`, `origin`, `license`,
     * `artefact-role`, `app-signing-cert-sha256`, `subject-*`).
     */
    public val EXCLUDED_OPTIONS: Set<String> =
        sortedSetOf("output", "force", "bundle", "format", "jobs", "timeout", "temp-dir", "quiet", "verbose", "reproducible")

    /** Key of the evaluation date in the options hash; always taken from [dev.cbomatic.api.RunInfo.asOf]. */
    public const val AS_OF: String = "as-of"

    /** `urn:uuid:<v4>` from [random]. */
    public fun random(random: () -> UUID): String = URN + random()

    /** `urn:uuid:<v5>` for `--reproducible`. */
    public fun reproducible(inv: Inventory): String = URN + v5(NAMESPACE, name(inv))

    /** The A.8 name string of the v5 serial. */
    public fun name(inv: Inventory): String {
        val tool = inv.toolInfo
        val pack = tool.rulePack
        return "${inv.subject.sha256.lowercase()}|${tool.version}|${pack.id}@${pack.version}|" +
            "${optionsHash(inv.runInfo.effectiveOptions, inv.runInfo.asOf.toString())}|${inv.runInfo.supplementSha256?.lowercase() ?: NO_SUPPLEMENT}"
    }

    /**
     * Lower-case hex SHA-256 of the canonical JSON (sorted keys, no spaces) of the effective options without
     * [EXCLUDED_OPTIONS], with `as-of` set to [asOf].
     */
    public fun optionsHash(effective: SortedMap<String, String>, asOf: String): String {
        val kept = effective.filterKeys { it !in EXCLUDED_OPTIONS }.toSortedMap()
        kept[AS_OF] = asOf
        val canonical = Json.encodeToString(JsonObject.serializer(), JsonObject(kept.mapValues { JsonPrimitive(it.value) }))
        return Hashing.sha256Hex(canonical)
    }

    /** RFC 4122 name-based UUID, version 5 (SHA-1). */
    public fun v5(namespace: UUID, name: String): UUID {
        val ns = ByteBuffer.allocate(UUID_BYTES).putLong(namespace.mostSignificantBits).putLong(namespace.leastSignificantBits).array()
        val sha1 = MessageDigest.getInstance("SHA-1").run {
            update(ns)
            update(name.toByteArray(Charsets.UTF_8))
            digest()
        }
        sha1[VERSION_BYTE] = ((sha1[VERSION_BYTE].toInt() and VERSION_MASK) or VERSION_5).toByte()
        sha1[VARIANT_BYTE] = ((sha1[VARIANT_BYTE].toInt() and VARIANT_MASK) or VARIANT_RFC4122).toByte()
        val b = ByteBuffer.wrap(sha1, 0, UUID_BYTES)
        return UUID(b.long, b.long)
    }
}
