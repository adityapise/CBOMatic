import java.io.File
import java.util.zip.ZipFile
import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.MapProperty
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.Classpath
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction

/**
 * Writes `THIRD-PARTY-NOTICES.txt` (DESIGN A.17): one line per bundled library (licence from the checked-in
 * [components] table), the licence and notice files inside the jars, and the checked-in [texts]. A library that is not
 * in the table fails the build, so a new dependency cannot ship without a licence line.
 */
@CacheableTask
abstract class ThirdPartyNotices : DefaultTask() {
    /** `group:name:version` to jar file name, for every external library on the runtime class path. */
    @get:Input
    abstract val libraries: MapProperty<String, String>

    @get:Classpath
    abstract val jars: ConfigurableFileCollection

    /** Lines `group:name | licence`; `#` comments. */
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val components: RegularFileProperty

    /** The text placed before the library table. */
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val introduction: RegularFileProperty

    /** Licence texts and notices that no jar carries, in output order; the file name (for a `NOTICE`, also its folder) is the heading. */
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.NAME_ONLY)
    abstract val texts: ConfigurableFileCollection

    @get:OutputFile
    abstract val output: RegularFileProperty

    @TaskAction
    fun write() {
        val licences = components.get().asFile.readLines().map { it.substringBefore('#').trim() }.filter { it.isNotEmpty() }
            .associate { line -> line.substringBefore('|').trim() to line.substringAfter('|').trim() }
        val shipped = libraries.get().toSortedMap()
        val names = shipped.keys.map { it.substringBeforeLast(':') }.toSortedSet()
        if (names != licences.keys.toSortedSet()) {
            throw GradleException(
                "${components.get().asFile.name} must list exactly the bundled libraries. " +
                    "Not listed: ${names - licences.keys}; not bundled: ${licences.keys - names}.",
            )
        }
        val text = buildString {
            append(clean(introduction.get().asFile.readText())).append("\n\n")
            for (id in shipped.keys) append(id).append("  -  ").append(licences.getValue(id.substringBeforeLast(':'))).append('\n')
            for (file in texts.files) section(if (file.extension == "txt") file.nameWithoutExtension else "${file.parentFile.name}: ${file.name}", file.readText())
            for ((content, sources) in embeddedTexts(shipped)) section(sources.joinToString("\n"), content)
        }
        output.get().asFile.writeText(text, Charsets.UTF_8)
    }

    /** The licence files inside the jars; equal texts appear once, headed by all their sources. */
    private fun embeddedTexts(shipped: Map<String, String>): Map<String, List<String>> {
        val byName = jars.files.associateBy(File::getName)
        val found = linkedMapOf<String, MutableList<String>>()
        for (name in shipped.values.sorted()) {
            ZipFile(byName.getValue(name)).use { zip ->
                val entries = zip.entries().asSequence().filter { !it.isDirectory && LICENCE_FILE.matches(it.name) }.sortedBy { it.name }
                for (entry in entries) {
                    val content = clean(zip.getInputStream(entry).use { it.readBytes() }.toString(Charsets.UTF_8))
                    found.getOrPut(content) { mutableListOf() } += "$name: ${entry.name}"
                }
            }
        }
        return found
    }

    private fun StringBuilder.section(heading: String, content: String) {
        append('\n').append(RULE).append('\n').append(heading).append('\n').append(RULE).append("\n\n").append(clean(content)).append('\n')
    }

    private fun clean(text: String): String = text.replace("\r\n", "\n").trim('\n')

    private companion object {
        val RULE = "=".repeat(100)

        /** Files at the top or in `META-INF/`. JNA is used under Apache-2.0, so its other licence text is left out. */
        val LICENCE_FILE = Regex("(META-INF/)?([A-Za-z]+-)*(LICENSE|NOTICE|COPYING|AL2\\.0)(\\.(txt|md))?")
    }
}
