package dev.cbomatic.outputs.cyclonedx

import dev.cbomatic.outputs.Fx
import dev.cbomatic.outputs.csv.OutputContext
import dev.cbomatic.outputs.schema.CdxValidator
import java.time.Instant
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** Shared helpers for the CycloneDX tests. */
internal object CdxTest {
    /** One validator for all tests (building it parses the 1.7 schema). */
    val validator: CdxValidator by lazy { CdxValidator() }

    val FIXED_UUID: UUID = UUID.fromString("3b8e6c1a-0d2f-4c4e-9a51-6f1e2d3c4b5a")
    val TIMESTAMP: Instant = Instant.parse("2027-04-16T09:30:00Z")

    /** Fx context in default mode with a fixed timestamp. */
    fun defaultCtx(ctx: OutputContext = Fx.ctx()): OutputContext = ctx.copy(reproducible = false, timestamp = TIMESTAMP)

    fun bytes(ctx: OutputContext, uuid: UUID = FIXED_UUID): ByteArray = CycloneDxWriter.write(ctx) { uuid }

    fun text(ctx: OutputContext, uuid: UUID = FIXED_UUID): String = bytes(ctx, uuid).toString(Charsets.UTF_8)

    fun doc(ctx: OutputContext, uuid: UUID = FIXED_UUID): JsonObject = Json.parseToJsonElement(text(ctx, uuid)).jsonObject

    /** Writes, validates against the bundled schemas and returns the parsed document. */
    fun valid(ctx: OutputContext): JsonObject {
        val t = text(ctx)
        val errors = validator.validate(t)
        assertTrue(errors.isEmpty(), "schema errors: $errors")
        return Json.parseToJsonElement(t).jsonObject
    }

    fun components(doc: JsonObject): List<JsonObject> = doc.getValue("components").jsonArray.map { it.jsonObject }

    fun component(doc: JsonObject, ref: String): JsonObject = components(doc).single { it.str("bom-ref") == ref }

    /** `properties` as name → values. */
    fun props(o: JsonObject): Map<String, List<String>> =
        (o["properties"] as? JsonArray).orEmpty().map { it.jsonObject }.groupBy({ it.str("name") }, { it.str("value") })

    fun prop(o: JsonObject, name: String): String? = props(o)[name]?.single()

    fun assertProp(o: JsonObject, name: String, value: String) = assertEquals(value, prop(o, name), "property $name of ${o["bom-ref"]}")

    fun JsonObject.str(key: String): String = getValue(key).jsonPrimitive.content

    fun JsonObject.obj(key: String): JsonObject = getValue(key).jsonObject

    fun JsonObject.path(vararg keys: String): JsonObject = keys.fold(this) { o, k -> o.obj(k) }
}
