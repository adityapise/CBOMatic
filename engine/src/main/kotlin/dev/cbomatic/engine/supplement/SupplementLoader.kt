package dev.cbomatic.engine.supplement

import dev.cbomatic.api.Hashing
import dev.cbomatic.engine.config.SafeYaml
import dev.cbomatic.engine.config.YamlRuleException
import dev.cbomatic.engine.config.YamlValue
import dev.cbomatic.engine.runner.UsageException
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.time.OffsetDateTime
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.time.format.DateTimeParseException

/**
 * The supplement `product:` block (§8.9, the same schema as the v0.2 `cbomatic.yaml`). The CLI resolves each value
 * with precedence CLI flag > supplement > default (§8.5). [appSigningCertSha256] is lower-case hex without colons.
 */
public data class SupplementProduct(
    val name: String? = null,
    val version: String? = null,
    val supplier: String? = null,
    val origin: String? = null,
    val license: String? = null,
    val author: String? = null,
    val appSigningCertSha256: String? = null,
)

/** A loaded supplement: the assets part for the pipeline and the product part for the CLI. */
public data class LoadedSupplement(val supplement: Supplement, val product: SupplementProduct)

/**
 * Loader for the v0.1 supplement schema (§8.9): `schemaVersion: 1`, `product:` and `assets[].{bomRef, id, state,
 * creationDate, activationDate}`. Parsed with [SafeYaml] (5 MiB, no aliases, core tags, no duplicate keys). Every
 * problem is `CBM-E009` (exit 2) with the message "Supplement line <n>: <problem>." (§9.2): unknown fields, wrong types,
 * a state outside the CycloneDX 1.7 enum, a `date-time` that is not RFC 3339 with an offset. Key states `expired` and
 * `revoked` (words vendors use) map to CycloneDX `deactivated` and `compromised`. Dates are written back in UTC with
 * `Z` (§8.2). An empty value (`license:`) counts as absent. Error messages never quote values, only field names.
 */
public object SupplementLoader {
    public const val CODE: String = "CBM-E009"
    public const val SCHEMA_VERSION: Int = 1

    /** CycloneDX 1.7 `relatedCryptoMaterialProperties.state`. */
    public val STATES: List<String> = listOf("pre-activation", "active", "suspended", "deactivated", "compromised", "destroyed")

    /** Accepted synonyms and the CycloneDX value they map to. */
    public val STATE_ALIASES: Map<String, String> = sortedMapOf("expired" to "deactivated", "revoked" to "compromised")

    private const val SCHEMA = "schemaVersion"
    private const val PRODUCT = "product"
    private const val ASSETS = "assets"
    private const val BOM_REF = "bomRef"
    private const val STATE = "state"
    private const val CREATION = "creationDate"
    private const val ACTIVATION = "activationDate"
    private const val CERT = "appSigningCertSha256"
    private const val SHA256_HEX_LENGTH = 64

    public val TOP_FIELDS: List<String> = listOf(SCHEMA, PRODUCT, ASSETS)
    public val PRODUCT_FIELDS: List<String> = listOf("name", "version", "supplier", "origin", "license", "author", CERT)
    public val ASSET_FIELDS: List<String> = listOf(BOM_REF, "id", STATE, CREATION, ACTIVATION)

    private val dateTime = Regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$")
    private val hexChars = Regex("^[0-9a-fA-F]+$")

    /** Reads and checks [path]; a file that cannot be read is `CBM-E009` too. */
    public fun load(path: Path): LoadedSupplement {
        val bytes = try {
            if (Files.size(path) > SafeYaml.MAX_BYTES) fail(null, "file is larger than 5 MiB")
            Files.readAllBytes(path)
        } catch (_: IOException) {
            fail(null, "cannot read the file")
        }
        return parse(bytes)
    }

    public fun parse(bytes: ByteArray): LoadedSupplement {
        val root = try {
            SafeYaml.load(bytes, "supplement")
        } catch (e: YamlRuleException) {
            fail(e.line, e.message.orEmpty().substringAfter(": "))
        }
        if (root !is YamlValue.Map) fail(root.line, "the file must be a map with schemaVersion, product and assets")
        unknown(root, TOP_FIELDS, "")
        val version = root.entries[SCHEMA] as? YamlValue.Scalar ?: fail(root.line, "schemaVersion: 1 is missing")
        if (version.tag != "int" || version.text.trim() != SCHEMA_VERSION.toString()) fail(version.line, "schemaVersion must be 1")
        val product = when (val p = root.entries[PRODUCT]) {
            null -> SupplementProduct()
            is YamlValue.Scalar -> if (p.tag == "null") SupplementProduct() else fail(p.line, "product must be a map")
            is YamlValue.Map -> product(p)
            is YamlValue.Seq -> fail(p.line, "product must be a map")
        }
        val assets = when (val a = root.entries[ASSETS]) {
            null -> emptyList()
            is YamlValue.Scalar -> if (a.tag == "null") emptyList() else fail(a.line, "assets must be a list")
            is YamlValue.Seq -> a.items.map { asset(it) }
            is YamlValue.Map -> fail(a.line, "assets must be a list")
        }
        val seen = mutableSetOf<String>()
        assets.forEach { (asset, line) -> if (!seen.add(asset.bomRef)) fail(line, "bomRef appears twice") }
        return LoadedSupplement(Supplement(Hashing.sha256Hex(bytes), assets.map { it.first }), product)
    }

    /** `--app-signing-cert-sha256` and `product.appSigningCertSha256`: 64 hex characters, colons allowed (A.6). */
    public fun normaliseSha256(text: String): String? {
        val hex = text.trim().replace(":", "")
        return if (hex.length == SHA256_HEX_LENGTH && hexChars.matches(hex)) hex.lowercase() else null
    }

    private fun product(m: YamlValue.Map): SupplementProduct {
        unknown(m, PRODUCT_FIELDS, "product.")
        fun s(key: String) = text(m, key, "product.")
        val cert = s(CERT)?.let { normaliseSha256(it) ?: fail(m.keyLines[CERT], "product.$CERT must be 64 hex characters") }
        return SupplementProduct(s("name"), s("version"), s("supplier"), s("origin"), s("license"), s("author"), cert)
    }

    /** One `assets[]` entry and the line of its bomRef. */
    private fun asset(v: YamlValue): Pair<SupplementAsset, Int?> {
        if (v !is YamlValue.Map) fail(v.line, "each assets entry must be a map with bomRef")
        unknown(v, ASSET_FIELDS, "assets[].")
        val bomRef = text(v, BOM_REF, "assets[].") ?: fail(v.line, "assets entry without bomRef")
        val state = text(v, STATE, "assets[].")?.let { raw ->
            val s = raw.trim().lowercase()
            STATE_ALIASES[s] ?: s.takeIf { it in STATES }
                ?: fail(v.keyLines[STATE], "state must be one of ${(STATES + STATE_ALIASES.keys).joinToString(", ")}")
        }
        return SupplementAsset(bomRef.trim(), text(v, "id", "assets[]."), state, date(v, CREATION), date(v, ACTIVATION)) to v.keyLines[BOM_REF]
    }

    private fun date(m: YamlValue.Map, key: String): String? {
        val raw = text(m, key, "assets[].") ?: return null
        val bad = "$key must be a date-time like 2026-11-01T00:00:00Z (with Z or an offset)"
        if (!dateTime.matches(raw.trim())) fail(m.keyLines[key], bad)
        return try {
            DateTimeFormatter.ISO_INSTANT.format(OffsetDateTime.parse(raw.trim()).withOffsetSameInstant(ZoneOffset.UTC).toInstant())
        } catch (_: DateTimeParseException) {
            fail(m.keyLines[key], bad)
        }
    }

    /** A text field: str, int or float scalars as their source text; null or empty = absent; lists, maps, bools are errors. */
    private fun text(m: YamlValue.Map, key: String, prefix: String): String? = when (val v = m.entries[key]) {
        null -> null
        is YamlValue.Scalar -> when (v.tag) {
            "null" -> null
            "bool" -> fail(m.keyLines[key], "$prefix$key must be text")
            else -> v.text.takeIf { it.isNotBlank() }
        }
        else -> fail(m.keyLines[key], "$prefix$key must be text")
    }

    private fun unknown(m: YamlValue.Map, allowed: List<String>, prefix: String) {
        m.entries.keys.firstOrNull { it !in allowed }?.let { k ->
            fail(m.keyLines[k], "unknown field '$prefix${printable(k)}' (allowed: ${allowed.joinToString(", ")})")
        }
    }

    /** Field names are user input: keep them short and printable in messages. */
    private fun printable(k: String): String {
        val clean = k.map { if (it.isLetterOrDigit() || it in "._-") it else '?' }.joinToString("")
        return if (clean.length > MAX_NAME) clean.take(MAX_NAME) + "…" else clean
    }

    private const val MAX_NAME = 64

    private fun fail(line: Int?, problem: String): Nothing =
        throw UsageException(CODE, if (line != null && line > 0) "Supplement line $line: $problem." else "Supplement: $problem.")
}
