package e13

import com.networknt.schema.InputFormat
import com.networknt.schema.SchemaRegistry
import com.networknt.schema.SpecificationVersion
import com.networknt.schema.resource.InputStreamSource
import com.networknt.schema.resource.ResourceLoader
import dev.harrel.jsonschema.FormatEvaluatorFactory
import dev.harrel.jsonschema.SchemaResolver
import dev.harrel.jsonschema.ValidatorFactory
import dev.harrel.jsonschema.providers.KotlinxJsonNode
import java.io.File

/** The only four schema IRIs we serve; everything else must throw. */
val SCHEMA_MAP = mapOf(
    "http://cyclonedx.org/schema/bom-1.7.schema.json" to "bom-1.7.schema.json",
    "http://cyclonedx.org/schema/cryptography-defs.schema.json" to "cryptography-defs.schema.json",
    "http://cyclonedx.org/schema/spdx.schema.json" to "spdx.schema.json",
    "http://cyclonedx.org/schema/jsf-0.82.schema.json" to "jsf-0.82.schema.json",
)
const val BOM_ID = "http://cyclonedx.org/schema/bom-1.7.schema.json"

class OfflineIriRefused(iri: String) : RuntimeException("schema IRI not bundled: $iri")

fun resource(name: String): String =
    requireNotNull(object {}.javaClass.getResourceAsStream("/schemas/$name")) { name }.use { it.readBytes().decodeToString() }

val requested = sortedSetOf<String>()

fun strip(iri: String) = iri.substringBefore('#')

// ---------------- networknt 3.0.9 ----------------
class NetworkntCheck(bomOverride: String? = null) {
    private val loader = ResourceLoader { iri ->
        val s = strip(iri.toString()); requested += "networknt:$s"
        when {
            s == BOM_ID && bomOverride != null -> InputStreamSource { bomOverride.byteInputStream() }
            s in SCHEMA_MAP -> InputStreamSource { resource(SCHEMA_MAP.getValue(s)).byteInputStream() }
            s.startsWith("http://json-schema.org/") || s.startsWith("https://json-schema.org/") -> null // built-in meta-schemas
            else -> throw OfflineIriRefused(s)
        }
    }
    private val registry = SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_7) { b ->
        b.schemaLoader { l -> l.fetchRemoteResources(false).resourceLoaders { r -> r.values { it.add(0, loader) } } }
    }
    private val schema = registry.getSchema(com.networknt.schema.SchemaLocation.of(BOM_ID))

    fun validate(json: String): List<String> =
        schema.validate(json, InputFormat.JSON) { ctx -> ctx.executionConfig { it.formatAssertionsEnabled(true) } }
            .map { "${it.instanceLocation} ${it.keyword}: ${it.message}" }
}

// ---------------- dev.harrel 1.9.1 (kotlinx-serialization provider) ----------------
class HarrelCheck(bomOverride: String? = null) {
    private val resolver = SchemaResolver { iri ->
        val s = strip(iri); requested += "harrel:$s"
        when {
            s == BOM_ID && bomOverride != null -> SchemaResolver.Result.fromString(bomOverride)
            s in SCHEMA_MAP -> SchemaResolver.Result.fromString(resource(SCHEMA_MAP.getValue(s)))
            s.startsWith("http://json-schema.org/") || s.startsWith("https://json-schema.org/") -> SchemaResolver.Result.empty() // to harrel's bundled meta-schemas
            else -> throw OfflineIriRefused(s)
        }
    }
    private val validator = ValidatorFactory()
        .withJsonNodeFactory(KotlinxJsonNode.Factory())
        // Default constructor = format assertion for every dialect. (The Set<String> constructor takes vocabulary
        // URIs, not format names; draft-07 has no vocabularies, so any set switches format checks off.)
        // Needs the optional jmail library for idn-email.
        .withEvaluatorFactory(FormatEvaluatorFactory())
        .withSchemaResolver(resolver)
        .createValidator()
    private val bomUri = java.net.URI.create(BOM_ID)

    fun validate(json: String): List<String> {
        val r = validator.validate(bomUri, json)
        return if (r.isValid) emptyList() else r.errors.map { "${it.instanceLocation} ${it.keyword}: ${it.error}" }
    }
}

fun timeMs(block: () -> Unit): Double { val t = System.nanoTime(); block(); return (System.nanoTime() - t) / 1e6 }

fun main(args: Array<String>) {
    System.setOut(java.io.PrintStream(java.io.FileOutputStream(java.io.FileDescriptor.out), true, "UTF-8"))
    val dir = File(args.getOrElse(0) { "samples" })
    val inputs = listOf("a8-sample.json", "with-licence.json", "a8-sample-raw.json", "valid-cryptography-full-1.7.json", "bad-enum.json", "bad-date-time.json", "bad-date-time-2.json", "bad-date-time-3.json", "bad-date-time-4.json")
    println("java=${System.getProperty("java.version")} proxy=${System.getProperty("https.proxyHost")}:${System.getProperty("https.proxyPort")}")
    for (lib in listOf("networknt", "harrel")) {
        println("== $lib")
        lateinit var v: (String) -> List<String>
        val cold = timeMs {
            if (lib == "networknt") { val c = NetworkntCheck(); v = c::validate } else { val c = HarrelCheck(); v = c::validate }
            v(File(dir, "a8-sample.json").readText())
        }
        println("  cold (build + first validation of a8-sample): %.0f ms".format(cold))
        for (f in inputs) {
            val errs = v(File(dir, f).readText())
            println("  %-34s %s".format(f, if (errs.isEmpty()) "VALID" else "INVALID (${errs.size})"))
            errs.take(3).forEach { println("      $it") }
        }
        val text = File(dir, "valid-cryptography-full-1.7.json").readText()
        repeat(20) { v(text) }
        val warm = (0 until 100).map { timeMs { v(text) } }.sorted()
        println("  warm validation of valid-cryptography-full-1.7.json: median %.2f ms, p90 %.2f ms (100 runs)".format(warm[50], warm[90]))
        // unknown $ref IRI: a bom schema whose spdx $ref points to an outside host
        val evil = File(dir, "bom-1.7-evil-ref.schema.json").readText()
        val res = runCatching {
            val c: (String) -> List<String> = if (lib == "networknt") NetworkntCheck(evil)::validate else HarrelCheck(evil)::validate
            c(File(dir, "with-licence.json").readText())   // a licence id forces the spdx $ref to resolve
        }
        val e = res.exceptionOrNull()
        val chain = generateSequence(e) { it.cause }.map { "${it.javaClass.simpleName}: ${it.message?.take(110)}" }.toList()
        println("  evil \$ref schema: ${if (e == null) "NO EXCEPTION, result=${res.getOrNull()?.size} errors" else "THREW " + chain.joinToString(" <- ")}")
    }
    println("IRIs requested from our loaders:"); requested.forEach { println("  $it") }
}
