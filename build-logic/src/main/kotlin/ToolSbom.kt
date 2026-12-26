import groovy.json.JsonOutput
import groovy.json.JsonSlurper
import java.io.File
import java.time.Instant
import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction

private typealias Json = MutableMap<String, Any?>

/**
 * Writes `sbom/cbomatic-<version>.sbom.cdx.json` (DESIGN A.17) from the CycloneDX plugin's [pluginBom]:
 * - the plugin's clock time goes, so that two builds of a commit give the same zip; [timestamp] can set a fixed one;
 * - the plugin's `vcs` link goes: it is the git remote of the build machine, which can be a local path;
 * - modules without a jar (Kotlin multiplatform roots, BOMs) go, their dependencies move up: components = jars in `lib/`;
 * - licences come from the checked-in [licences] table, as in `THIRD-PARTY-NOTICES.txt`, so no POM is downloaded.
 */
@CacheableTask
abstract class ToolSbom : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val pluginBom: RegularFileProperty

    /** Lines `group:name | licence`; `#` comments. */
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val licences: RegularFileProperty

    /** Group of our own modules; they are under [ownLicence] and get [version]. */
    @get:Input
    abstract val ownGroup: Property<String>

    @get:Input
    abstract val ownLicence: Property<String>

    @get:Input
    abstract val version: Property<String>

    /** ISO 8601 UTC time for `metadata.timestamp` (the release workflow passes the commit time); absent: no timestamp. */
    @get:Input
    @get:Optional
    abstract val timestamp: Property<String>

    /** Holds only the folder `sbom`. */
    @get:OutputDirectory
    abstract val output: DirectoryProperty

    @TaskAction
    fun write() {
        // A build without -Pversion calls our modules "unspecified", also inside the package URLs.
        val text = pluginBom.get().asFile.readText().replace("@unspecified", "@" + version.get())
        val bom = json(JsonSlurper().parseText(text))
        val metadata = json(bom["metadata"])
        metadata.remove("timestamp")
        timestamp.orNull?.let { metadata["timestamp"] = Instant.parse(it).toString() }

        json(metadata["component"]).remove("externalReferences")

        val table = licences.get().asFile.readLines().map { it.substringBefore('#').trim() }.filter { it.isNotEmpty() }
            .associate { it.substringBefore('|').trim() to it.substringAfter('|').trim() }
        val (withoutJar, shipped) = list(bom["components"]).map(::json).partition { "type=pom" in it["purl"].toString() }
        for (component in shipped + json(metadata["component"])) complete(component, table)
        bom["components"] = shipped
        bom["dependencies"] = dependencies(list(bom["dependencies"]).map(::json), withoutJar.map { it["bom-ref"].toString() }.toSet())

        val folder = output.get().asFile
        folder.deleteRecursively() // the file name changes with the version
        val file = File(folder, "sbom/cbomatic-${version.get()}.sbom.cdx.json")
        file.parentFile.mkdirs()
        file.writeText(JsonOutput.prettyPrint(JsonOutput.toJson(bom)) + "\n", Charsets.UTF_8)
    }

    private fun complete(component: Json, table: Map<String, String>) {
        val own = component["group"] == ownGroup.get()
        if (own) component["version"] = version.get()
        val id = "${component["group"]}:${component["name"]}"
        val licence = if (own) ownLicence.get() else table[id] ?: throw GradleException("$id is not in ${licences.get().asFile.name}")
        component["licenses"] = listOf(mapOf("license" to mapOf("id" to licence)))
    }

    /** The graph without the [removed] nodes: what depended on one now depends on that node's own dependencies. */
    private fun dependencies(graph: List<Json>, removed: Set<String>): List<Json> {
        val edges = graph.associate { node -> node["ref"].toString() to list(node["dependsOn"]).map { it.toString() } }
        fun reach(ref: String, seen: MutableSet<String>): List<String> = edges[ref].orEmpty().flatMap {
            when {
                it !in removed -> listOf(it)
                seen.add(it) -> reach(it, seen)
                else -> emptyList()
            }
        }
        return (edges.keys - removed).sorted().map { mutableMapOf("ref" to it, "dependsOn" to (reach(it, mutableSetOf()) - it).distinct().sorted()) }
    }

    @Suppress("UNCHECKED_CAST")
    private fun json(value: Any?): Json = value as? Json ?: throw GradleException("unexpected SBOM from the CycloneDX plugin")

    private fun list(value: Any?): List<Any?> = value as? List<*> ?: emptyList<Any?>()
}
