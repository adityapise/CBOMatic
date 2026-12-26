package dev.cbomatic.tools.registry

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.security.MessageDigest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject

/**
 * Generates `engine/src/main/resources/cbomatic/registry/algorithms.json` (DESIGN A.13) from the vendored CycloneDX
 * 1.7.2 files: the algorithm families and their name patterns from `cryptography-defs.json`, the family and curve enums
 * from `cryptography-defs.schema.json`, and the primitive, mode, padding and cryptoFunctions enums from
 * `bom-1.7.schema.json` (owner decision P09). The output depends only on the input bytes: families are sorted by name,
 * every other list keeps its source order, keys have a fixed order, line ends are `\n`.
 * A family that the schema enum lacks is kept with `inFamilyEnum: false`.
 */
public object RegistryGenerator {
    public const val SPEC_TAG: String = "1.7.2"
    public const val SPEC_COMMIT: String = "349314a9d7671d7d2ca5b711a725f49a73979da6"
    public const val DEFS: String = "cryptography-defs.json"
    public const val DEFS_SCHEMA: String = "cryptography-defs.schema.json"
    public const val BOM_SCHEMA: String = "bom-1.7.schema.json"

    private val json = Json {
        prettyPrint = true
        prettyPrintIndent = "  "
    }

    /** Reads the three files in [vendorDir] and returns the generated document as UTF-8 text ending in `\n`. */
    public fun generate(vendorDir: Path): String {
        val defsBytes = Files.readAllBytes(vendorDir.resolve(DEFS))
        val defsSchemaBytes = Files.readAllBytes(vendorDir.resolve(DEFS_SCHEMA))
        val bomBytes = Files.readAllBytes(vendorDir.resolve(BOM_SCHEMA))
        val defs = parse(defsBytes)
        val defsSchema = parse(defsSchemaBytes).obj("definitions")
        val algProps = parse(bomBytes).obj("definitions").obj("cryptoProperties").obj("properties")
            .obj("algorithmProperties").obj("properties")

        val familyEnum = defsSchema.obj("algorithmFamiliesEnum").strings("enum")
        val curveEnum = defsSchema.obj("ellipticCurvesEnum").strings("enum")
        val families = defs.getValue("algorithms").jsonArray.map { it.jsonObject }.sortedBy { it.str("family") }

        val doc = buildJsonObject {
            putJsonObject("source") {
                put("tag", SPEC_TAG)
                put("commit", SPEC_COMMIT)
                putJsonObject("sha256") {
                    put(BOM_SCHEMA, sha256(bomBytes))
                    put(DEFS, sha256(defsBytes))
                    put(DEFS_SCHEMA, sha256(defsSchemaBytes))
                }
            }
            put("lastUpdated", defs.str("lastUpdated"))
            putJsonObject("enums") {
                put("algorithmFamily", strings(familyEnum))
                put("cryptoFunctions", strings(algProps.obj("cryptoFunctions").obj("items").strings("enum")))
                put("ellipticCurve", strings(curveEnum))
                put("mode", strings(algProps.obj("mode").strings("enum")))
                put("padding", strings(algProps.obj("padding").strings("enum")))
                put("primitive", strings(algProps.obj("primitive").strings("enum")))
            }
            putJsonArray("families") {
                for (f in families) {
                    add(
                        buildJsonObject {
                            put("family", f.str("family"))
                            // 1.7.2 lists five families (ANSI-KDF, RSA-X931, SP800-56C, SSH-KDF, TLS-PRF) that its own
                            // algorithmFamiliesEnum lacks; such a family must never be written as algorithmFamily.
                            put("inFamilyEnum", f.str("family") in familyEnum)
                            putJsonArray("variants") {
                                for (v in f.getValue("variant").jsonArray.map { it.jsonObject }) {
                                    add(
                                        buildJsonObject {
                                            put("pattern", v.str("pattern"))
                                            put("primitive", v.str("primitive"))
                                        },
                                    )
                                }
                            }
                        },
                    )
                }
            }
        }
        return json.encodeToString(JsonElement.serializer(), doc).replace("\r\n", "\n") + "\n"
    }

    /** Generates and writes [output] as UTF-8. */
    public fun write(vendorDir: Path, output: Path) {
        output.parent?.let { Files.createDirectories(it) }
        Files.write(output, generate(vendorDir).toByteArray(Charsets.UTF_8))
    }

    private fun parse(bytes: ByteArray): JsonObject = Json.parseToJsonElement(bytes.toString(Charsets.UTF_8)).jsonObject

    private fun JsonObject.obj(key: String): JsonObject = getValue(key).jsonObject

    private fun JsonObject.str(key: String): String = getValue(key).jsonPrimitive.content

    private fun JsonObject.strings(key: String): List<String> = getValue(key).jsonArray.map { it.jsonPrimitive.content }

    private fun strings(values: List<String>): JsonArray = buildJsonArray { values.forEach { add(JsonPrimitive(it)) } }

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it.toInt() and 0xff) }
}

/** `generateRegistry <vendorDir> <output>`. */
public fun main(args: Array<String>) {
    require(args.size == 2) { "usage: generateRegistry <vendorDir> <output>" }
    RegistryGenerator.write(Paths.get(args[0]), Paths.get(args[1]))
}
