package dev.cbomatic.outputs.schema

import com.networknt.schema.InputFormat
import com.networknt.schema.Schema
import com.networknt.schema.SchemaLocation
import com.networknt.schema.SchemaRegistry
import com.networknt.schema.SpecificationVersion
import com.networknt.schema.resource.InputStreamSource
import com.networknt.schema.resource.ResourceLoader
import dev.cbomatic.outputs.sanitise.Sanitiser
import java.io.IOException
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.ByteBuffer

/** A schema IRI outside the four bundled CycloneDX 1.7.2 schemas was requested (§11.1): never fetched, always refused. */
public class OfflineIriRefused(public val iri: String) : RuntimeException("schema IRI not bundled: ${Sanitiser.terminal(iri)}")

/** One schema violation: JSON path in the instance, the failing keyword and a sanitised message. */
public data class SchemaError(val instanceLocation: String, val keyword: String, val message: String)

/**
 * Offline CycloneDX 1.7 validator (DESIGN §8.2, §11.1, Appendix B; chosen in M0-05): networknt json-schema-validator
 * with a draft-07 registry, remote fetching off, our [ResourceLoader] first. The loader serves the four bundled 1.7.2
 * schemas from the classpath ([SCHEMA_MAP]) and throws [OfflineIriRefused] for any other IRI; the draft-07 meta-schema
 * comes from inside the networknt jar. Format assertions (`date-time`) are on for every validation.
 *
 * [bomSchemaOverride] replaces the text of the bom schema (tests only: a schema whose `$ref` points elsewhere).
 */
public class CdxValidator internal constructor(private val bomSchemaOverride: String?) {
    public constructor() : this(null)

    private val loader = ResourceLoader { iri ->
        val s = iri.toString().substringBefore('#')
        when {
            s == BOM_ID && bomSchemaOverride != null -> InputStreamSource { bomSchemaOverride.byteInputStream(StandardCharsets.UTF_8) }
            s in SCHEMA_MAP -> InputStreamSource { resource(SCHEMA_MAP.getValue(s)) }
            s.startsWith(META_HTTP) || s.startsWith(META_HTTPS) -> null
            else -> throw OfflineIriRefused(s)
        }
    }

    private val schema: Schema by lazy {
        val registry = SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_7) { b ->
            b.schemaLoader { l -> l.fetchRemoteResources(false).resourceLoaders { r -> r.values { it.add(0, loader) } } }
        }
        registry.getSchema(SchemaLocation.of(BOM_ID))
    }

    /** Errors of [json] against CycloneDX 1.7 (empty = valid), sorted. Throws [OfflineIriRefused] on an unbundled IRI. */
    public fun validate(json: String): List<SchemaError> =
        schema.validate(json, InputFormat.JSON) { ctx -> ctx.executionConfig { it.formatAssertionsEnabled(true) } }
            .map { e -> SchemaError(e.instanceLocation.toString(), e.keyword ?: "", Sanitiser.terminal(e.message ?: "")) }
            .sortedWith(compareBy<SchemaError> { it.instanceLocation }.thenBy { it.keyword }.thenBy { it.message })
            .distinct()

    /**
     * Validates the CBOM file at [path] (for the CLI `validate` command, P20). A file that is not UTF-8 or not JSON gives
     * one error with keyword `json`; parser exception text is never copied (§11.4).
     */
    public fun validate(path: Path): List<SchemaError> {
        val text = try {
            StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(Files.readAllBytes(path))).toString().removePrefix(BOM_CHAR)
        } catch (_: CharacterCodingException) {
            return listOf(SchemaError("$", KEYWORD_JSON, "file is not valid UTF-8"))
        }
        // The parser reads an empty document as a missing value, not as a syntax error.
        if (text.isBlank()) return listOf(SchemaError("$", KEYWORD_JSON, "file is empty"))
        return try {
            validate(text)
        } catch (e: OfflineIriRefused) {
            throw e
        } catch (_: IOException) {
            listOf(SchemaError("$", KEYWORD_JSON, "file is not valid JSON"))
        } catch (_: RuntimeException) {
            listOf(SchemaError("$", KEYWORD_JSON, "file is not valid JSON"))
        }
    }

    public companion object {
        /** `$id` of the bom schema. */
        public const val BOM_ID: String = "http://cyclonedx.org/schema/bom-1.7.schema.json"

        /** The only schema IRIs served (their `$id`s) → bundled file names. */
        public val SCHEMA_MAP: Map<String, String> = sortedMapOf(
            BOM_ID to "bom-1.7.schema.json",
            "http://cyclonedx.org/schema/cryptography-defs.schema.json" to "cryptography-defs.schema.json",
            "http://cyclonedx.org/schema/spdx.schema.json" to "spdx.schema.json",
            "http://cyclonedx.org/schema/jsf-0.82.schema.json" to "jsf-0.82.schema.json",
        )

        /** Classpath folder of the bundled schemas. */
        public const val RESOURCE_DIR: String = "/cbomatic/schema/cdx-1.7.2/"

        private const val META_HTTP = "http://json-schema.org/"
        private const val META_HTTPS = "https://json-schema.org/"
        /** Keyword of the single error for a file that is not UTF-8 JSON (`validate` → `CBM-E014`). */
        public const val KEYWORD_JSON: String = "json"
        private const val BOM_CHAR = "\uFEFF"

        /** A bundled schema file as a stream. */
        internal fun resource(fileName: String) =
            requireNotNull(CdxValidator::class.java.getResourceAsStream(RESOURCE_DIR + fileName)) { "bundled schema missing: $fileName" }
    }
}
