import java.io.ByteArrayOutputStream
import java.io.File
import java.util.Properties
import javax.inject.Inject
import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.FileSystemOperations
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Classpath
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import org.gradle.process.ExecOperations
import org.gradle.work.DisableCachingByDefault

/** The two operating systems with a bundled runtime (DESIGN A.17). [releaseName] is `OS_NAME` in a JDK's `release` file. */
enum class ReleaseOs(val releaseName: String, private val exe: String) {
    WINDOWS("Windows", ".exe"),
    LINUX("Linux", ""),
    ;

    fun tool(jdk: File, name: String): File = jdk.resolve("bin").resolve(name + exe)

    companion object {
        fun current(): ReleaseOs? {
            val name = System.getProperty("os.name")
            return entries.firstOrNull { name.startsWith(it.releaseName) }
        }
    }
}

/**
 * The bundled runtime of one OS zip (DESIGN A.17, release workflow steps 2 and 3): `jdeps` lists the JDK modules the
 * shipped jars need, the list must equal the checked-in [modulesFile], then `jlink` links exactly those modules.
 * `jlink` runs only on the OS it links for, with a Temurin 25 JDK whose folder comes from outside the repository.
 */
@DisableCachingByDefault(because = "the runtime is large and specific to the machine's JDK")
abstract class JlinkRuntime : DefaultTask() {
    @get:Inject
    abstract val exec: ExecOperations

    @get:Inject
    abstract val files: FileSystemOperations

    /** The OS this runtime is for. */
    @get:Input
    abstract val target: Property<ReleaseOs>

    /** Folder of the unpacked JDK; without it only this task fails. */
    @get:Input
    @get:Optional
    abstract val jdkHome: Property<String>

    /** Our own jars: the starting points of `jdeps`. Analyzers and writers are found by ServiceLoader, so `cli` alone is not enough. */
    @get:Classpath
    abstract val roots: ConfigurableFileCollection

    /** Every shipped jar. */
    @get:Classpath
    abstract val libraries: ConfigurableFileCollection

    /** Modules that `jdeps` cannot see (providers, `Unsafe`). */
    @get:Input
    abstract val extraModules: ListProperty<String>

    /** `release/jlink-modules.txt`: one module per line, `#` comments. */
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val modulesFile: RegularFileProperty

    @get:OutputDirectory
    abstract val runtime: DirectoryProperty

    @TaskAction
    fun link() {
        val os = target.get()
        if (ReleaseOs.current() != os) {
            throw GradleException("jlink builds a runtime only for the OS it runs on: run this task on ${os.releaseName} x64.")
        }
        val jdk = checkedJdk(os)
        val modules = checkedModules(os, jdk)
        val out = runtime.get().asFile
        files.delete { delete(out) } // jlink refuses an existing folder
        run(
            os.tool(jdk, "jlink"),
            listOf(
                "--add-modules", modules.joinToString(","), "--strip-debug", "--no-header-files", "--no-man-pages",
                "--compress", "zip-6", "--output", out.path,
            ),
        )
        // jlink copies the module licences (runtime/legal) but not the distribution's own notice file.
        jdk.resolve("NOTICE").takeIf { it.isFile }?.copyTo(out.resolve("NOTICE"))
    }

    private fun checkedJdk(os: ReleaseOs): File {
        val home = jdkHome.orNull?.takeIf { it.isNotBlank() }
            ?: throw GradleException("This task needs an unpacked Temurin 25 JDK for ${os.releaseName} x64: pass -PjlinkJdk=<folder> or set CBOMATIC_JLINK_JDK.")
        val jdk = File(home)
        val release = jdk.resolve("release")
        if (!release.isFile || !os.tool(jdk, "jlink").isFile || !os.tool(jdk, "jdeps").isFile) {
            throw GradleException("No JDK with jlink and jdeps in $home (a JRE is not enough).")
        }
        val facts = Properties().apply { release.reader(Charsets.UTF_8).use { load(it) } }
        fun fact(name: String): String = facts.getProperty(name).orEmpty().trim('"')
        val found = listOf(fact("IMPLEMENTOR"), fact("JAVA_VERSION").substringBefore('.'), fact("OS_NAME"), fact("OS_ARCH"))
        val wanted = listOf("Eclipse Adoptium", "25", os.releaseName, "x86_64")
        if (found != wanted) throw GradleException("The bundled runtime needs ${wanted.joinToString(" ")}, but $home is ${found.joinToString(" ")}.")
        return jdk
    }

    private fun checkedModules(os: ReleaseOs, jdk: File): List<String> {
        val classPath = libraries.files.joinToString(File.pathSeparator) { it.path }
        val printed = run(
            os.tool(jdk, "jdeps"),
            listOf("--ignore-missing-deps", "--multi-release", "17", "--print-module-deps", "--class-path", classPath) + roots.files.map { it.path }.sorted(),
        )
        val needed = (printed.trim().split(',').map { it.trim() } + extraModules.get()).toSortedSet()
        val listed = modulesFile.get().asFile.readLines().map { it.substringBefore('#').trim() }.filter { it.isNotEmpty() }.toSortedSet()
        if (needed != listed) {
            throw GradleException(
                "The shipped jars need other JDK modules than ${modulesFile.get().asFile.name} lists. " +
                    "Add: ${(needed - listed).ifEmpty { "none" }}; remove: ${(listed - needed).ifEmpty { "none" }}.",
            )
        }
        return listed.toList()
    }

    /** Runs a JDK tool and returns its standard output; its messages are shown only when it fails. */
    private fun run(tool: File, arguments: List<String>): String {
        val out = ByteArrayOutputStream()
        val err = ByteArrayOutputStream()
        val result = exec.exec {
            commandLine(listOf(tool.path) + arguments)
            environment.keys.removeAll(setOf("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS"))
            standardOutput = out
            errorOutput = err
            isIgnoreExitValue = true
        }
        if (result.exitValue != 0) throw GradleException("${tool.name} failed with exit ${result.exitValue}:\n$out$err")
        return out.toString(Charsets.UTF_8)
    }
}
