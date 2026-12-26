package dev.cbomatic.analyzers.pin

import dev.cbomatic.api.CaRole
import dev.cbomatic.api.Hashing.toHex
import java.io.BufferedReader
import java.io.InputStream
import java.time.Instant
import java.time.LocalDate
import java.util.Base64
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.int
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** One certificate of a pin-db record (A.12); [expired] is the snapshot-date value, the lookup re-checks at as-of. */
public data class PinDbEntryCert(
    val certSha256: String,
    val label: String,
    val subject: String,
    val issuer: String,
    val notBefore: Instant,
    val notAfter: Instant,
    val caRole: CaRole,
    val stores: List<String>,
    val inPublicRootStore: Boolean,
)

/** One pin-db record: one SubjectPublicKeyInfo and every CA certificate that carries it. */
public data class PinDbRecord(
    val spkiSha256b64: String,
    val spkiSha1b64: String,
    val keyAlg: String,
    val curve: String?,
    val keySize: Int?,
    val certs: List<PinDbEntryCert>,
)

/**
 * The bundled pin-db snapshot (`cbomatic/pindb/pindb.jsonl`, A.12), loaded once per JVM on first use. Lines are indexed
 * by their two SPKI hashes without parsing; a record is parsed only when a pin hits it. A missing resource (emergency
 * cut E-1) gives an empty database: every pin is then an unresolved key hash.
 */
public class PinDb private constructor(
    public val snapshotDate: LocalDate?,
    private val bySha256: Map<String, String>,
    private val bySha1: Map<String, String>,
) {
    public val size: Int get() = bySha256.size

    /** The record whose SPKI hash (`sha256` or `sha1`, base64 as in the pin) is [base64], or null. */
    public fun find(alg: String, base64: String): PinDbRecord? {
        val line = when (alg) {
            SHA256 -> bySha256[base64]
            SHA1 -> bySha1[base64]
            else -> null
        } ?: return null
        return parse(line)
    }

    public companion object {
        public const val RESOURCE: String = "/cbomatic/pindb/pindb.jsonl"
        public const val FORMAT: Int = 1
        internal const val SHA256 = "sha256"
        internal const val SHA1 = "sha1"

        /** `{"spkiSha256b64":"<44>","spkiSha1b64":"<28>"` opens every record line (the builder writes this order). */
        private val KEYS = Regex("^\\{\"spkiSha256b64\":\"([A-Za-z0-9+/]{43}=)\",\"spkiSha1b64\":\"([A-Za-z0-9+/]{27}=)\"")

        public val EMPTY: PinDb = PinDb(null, emptyMap(), emptyMap())

        /** The bundled snapshot; [EMPTY] when the resource is not on the class path. */
        public val bundled: PinDb by lazy { PinDb::class.java.getResourceAsStream(RESOURCE)?.use { read(it) } ?: EMPTY }

        /** Reads a pin-db file: header line, then one record per line. A malformed file is a build error of the tool. */
        public fun read(input: InputStream): PinDb {
            val reader = BufferedReader(input.reader(Charsets.UTF_8))
            val header = Json.parseToJsonElement(requireNotNull(reader.readLine()) { "empty pin-db" }).jsonObject
            check(header["pindb"]?.jsonPrimitive?.intOrNull == FORMAT) { "unsupported pin-db format" }
            val date = LocalDate.parse(header.string("snapshotDate"))
            val count = header.getValue("records").jsonPrimitive.int
            val bySha256 = HashMap<String, String>()
            val bySha1 = HashMap<String, String>()
            reader.lineSequence().forEach { line ->
                val m = checkNotNull(KEYS.find(line)) { "malformed pin-db record" }
                check(bySha256.put(m.groupValues[1], line) == null) { "duplicate SPKI in pin-db" }
                // Two SPKIs with one SHA-1 would be a SHA-1 collision; the first one (byte order of the SHA-256) is kept.
                bySha1.putIfAbsent(m.groupValues[2], line)
            }
            check(bySha256.size == count) { "pin-db header record count does not match" }
            return PinDb(date, bySha256, bySha1)
        }

        internal fun parse(line: String): PinDbRecord {
            val o = Json.parseToJsonElement(line).jsonObject
            return PinDbRecord(
                spkiSha256b64 = o.string("spkiSha256b64"),
                spkiSha1b64 = o.string("spkiSha1b64"),
                keyAlg = o.string("keyAlg"),
                curve = o.optString("curve"),
                keySize = (o["keySize"] as? JsonPrimitive)?.intOrNull,
                certs = o.getValue("certs").jsonArray.map { cert(it.jsonObject) },
            )
        }

        private fun cert(o: JsonObject) = PinDbEntryCert(
            certSha256 = o.string("certSha256"),
            label = o.string("label"),
            subject = o.string("subject"),
            issuer = o.string("issuer"),
            notBefore = Instant.parse(o.string("notBefore")),
            notAfter = Instant.parse(o.string("notAfter")),
            caRole = CaRole.valueOf(o.string("caRole")),
            stores = (o["stores"] as? JsonArray).orEmpty().map { it.jsonPrimitive.content },
            inPublicRootStore = o["inPublicRootStore"]?.jsonPrimitive?.booleanOrNull == true,
        )

        private fun JsonObject.string(name: String): String = getValue(name).jsonPrimitive.content

        private fun JsonObject.optString(name: String): String? = (this[name] as? JsonPrimitive)?.takeIf { it.isString }?.content

        /** Lower-case hex of a base64 SPKI hash. */
        internal fun hex(base64: String): String = Base64.getDecoder().decode(base64).toHex()
    }
}
