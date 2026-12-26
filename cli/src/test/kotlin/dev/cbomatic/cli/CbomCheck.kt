package dev.cbomatic.cli

import dev.cbomatic.outputs.schema.CdxValidator
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.fail
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * §10 #11: every `cbom.cdx.json` a `:cli` test writes is checked against the bundled 1.7.2 schemas. The helpers that run
 * a real scan ([CliFx.real], [Goldens.scan], the launcher of `EndToEndSmokeTest`) call [assertAllValid] after each run.
 */
object CbomCheck {
    private const val FILE_NAME = "cbom.cdx.json"
    private const val MAX_ERRORS = 20
    private val validator by lazy { CdxValidator() }

    /** Validates every CBOM below [root] and returns them, sorted; fails with the schema errors of the first bad one. */
    fun assertAllValid(root: Path): List<Path> {
        val files = Files.walk(root).use { s -> s.filter { it.fileName?.toString() == FILE_NAME }.sorted().toList() }
        for (file in files) {
            val errors = validator.validate(file)
            if (errors.isNotEmpty()) {
                val shown = errors.take(MAX_ERRORS).joinToString("\n") { "  ${it.instanceLocation}: ${it.message}" }
                fail("${root.relativize(file)}: ${errors.size} schema error(s)\n$shown")
            }
        }
        return files
    }
}

/** The parts of a written CBOM that tests look at. */
class CbomView(file: Path) {
    private val root: JsonObject = Json.parseToJsonElement(Files.readString(file)).jsonObject
    private val metadata: JsonObject = root.getValue("metadata").jsonObject

    val components: List<JsonObject> = (root["components"] as? JsonArray).orEmpty().map { it.jsonObject }

    /** `metadata.component`: the scanned artefact, or the SDK in SDK-in-host mode. */
    val subject: JsonObject = metadata.getValue("component").jsonObject
    val subjectType: String = subject.getValue("type").jsonPrimitive.content

    /** bom-refs in `provides` of the dependency entry [ref]. */
    fun provides(ref: String): List<String> = root.getValue("dependencies").jsonArray.map { it.jsonObject }.single { it.getValue("ref").jsonPrimitive.content == ref }
        .get("provides")?.jsonArray.orEmpty().map { it.jsonPrimitive.content }

    /** The `aggregate` of every composition. */
    val compositions: List<String> = root.getValue("compositions").jsonArray.map { it.jsonObject.getValue("aggregate").jsonPrimitive.content }

    /** The one component called [name]. */
    fun component(name: String): JsonObject = components.single { it.getValue("name").jsonPrimitive.content == name }

    /** `<owner kind> <component name>: <capabilities>` of every component with capabilities. */
    val capabilities: List<String>
        get() = components.mapNotNull { c -> property(c, "capabilities")?.let { "${property(c, "owner")} ${c.getValue("name").jsonPrimitive.content}: $it" } }

    /** Every place of the assets that [ruleId] hit (the CSV evidence cells show three at most). */
    fun locations(ruleId: String): List<String> = components.filter { property(it, "finding:$ruleId") != null }
        .flatMap { it.getValue("evidence").jsonObject.getValue("occurrences").jsonArray }.map { it.jsonObject.getValue("location").jsonPrimitive.content }

    /** `metadata.properties` value of `cbomatic:`[name]; null when absent. */
    fun metadataProperty(name: String): String? = property(metadata, name)

    /** `properties` value of `cbomatic:`[name] in [owner]; null when absent. */
    fun property(owner: JsonObject, name: String): String? = owner["properties"]?.jsonArray?.map { it.jsonObject }
        ?.firstOrNull { it["name"]?.jsonPrimitive?.content == "cbomatic:$name" }?.get("value")?.jsonPrimitive?.content
}
