package dev.cbomatic.cli

import com.lemonappdev.konsist.api.Konsist
import com.lemonappdev.konsist.api.container.KoScope
import com.lemonappdev.konsist.api.declaration.KoFileDeclaration
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.exists
import kotlin.io.path.readText
import kotlin.test.Test
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * DESIGN Appendix A.13 architecture rules 1-6, plus "no module depends on :tools".
 * Scopes are the main source sets of the shipped modules; :tools and test code are not shipped.
 */
class ArchitectureTest {
    private val shippedModules = listOf("api", "proto", "engine", "analyzers", "outputs", "cli")

    private fun scope(module: String): KoScope? {
        val dir = "$module/src/main/kotlin"
        return if (rootDir.resolve(dir).exists()) Konsist.scopeFromDirectory(dir) else null
    }

    private fun shippedFiles(): List<KoFileDeclaration> = shippedModules.mapNotNull(::scope).flatMap { it.files }

    private fun importViolations(module: String, allowed: (String) -> Boolean): List<String> =
        scope(module)?.files.orEmpty().flatMap { file ->
            file.imports.map { it.name }.filterNot(allowed).map { "${file.path.relative()}: import $it" }
        }

    private fun textViolations(files: List<KoFileDeclaration>, patterns: List<String>, exempt: (KoFileDeclaration) -> Boolean = { false }): List<String> =
        files.filterNot(exempt).flatMap { file ->
            val code = stripComments(file.text)
            patterns.filter { Regex("(?<![A-Za-z0-9_])" + Regex.escape(it)).containsMatchIn(code) }
                .map { "${file.path.relative()}: uses $it" }
        }

    @Test
    fun `rule 1 - api imports only kotlin, kotlinx serialization and java`() {
        assertNone(
            importViolations("api") {
                it.startsWith("kotlin.") || it.startsWith("kotlinx.serialization.") || it.startsWith("java.") ||
                    it.startsWith("dev.cbomatic.api.")
            },
        )
    }

    @Test
    fun `rule 2 - engine imports no analyzers or outputs`() {
        assertNone(
            importViolations("engine") {
                !it.startsWith("dev.cbomatic.analyzers.") && !it.startsWith("dev.cbomatic.outputs.")
            },
        )
    }

    @Test
    fun `rule 3 - analyzers and outputs import no engine and not each other`() {
        assertNone(
            importViolations("analyzers") {
                !it.startsWith("dev.cbomatic.engine.") && !it.startsWith("dev.cbomatic.outputs.")
            } + importViolations("outputs") {
                !it.startsWith("dev.cbomatic.engine.") && !it.startsWith("dev.cbomatic.analyzers.")
            },
        )
    }

    @Test
    fun `rule 4 - offline - no network classes or calls in shipped code`() {
        val banned = listOf(
            "java.net.http.", "java.net.Socket", "java.net.ServerSocket", "java.net.DatagramSocket",
            "java.net.HttpURLConnection", "java.net.URLConnection",
        )
        val importHits = shippedFiles().flatMap { file ->
            file.imports.map { it.name }.filter { name -> banned.any { name.startsWith(it) } }
                .map { "${file.path.relative()}: import $it" }
        }
        val textHits = textViolations(shippedFiles(), banned + listOf(".openConnection(", ".openStream("))
        assertNone(importHits + textHits)
    }

    @Test
    fun `rule 5 - clock - only RunClock calls Instant now`() {
        // A.3: RunClock owns Instant.now and the system zone (the local folder-name date, Appendix I #21); nothing else may call them.
        val anywhere = listOf("LocalDate.now(", "System.currentTimeMillis(", "Clock.systemDefaultZone(")
        val nowHits = textViolations(shippedFiles(), listOf("Instant.now(", "ZoneId.systemDefault(")) { it.name == "RunClock" }
        assertNone(nowHits + textViolations(shippedFiles(), anywhere))
    }

    @Test
    fun `rule 6 - no console output outside cli Main and the child protocol writer`() {
        // Allowed: dev.cbomatic.cli.Main and ChildMain's protocol writer (dev.cbomatic.engine.child).
        val allowed = setOf("dev.cbomatic.cli/Main", "dev.cbomatic.engine.child/ChildMain", "dev.cbomatic.engine.child/ProtocolWriter")
        assertNone(
            textViolations(shippedFiles(), listOf("println(", "print(", "System.out", "System.err")) {
                "${it.packagee?.name}/${it.name}" in allowed
            },
        )
    }

    @Test
    fun `no module depends on tools`() {
        val hits = Files.list(rootDir).use { dirs ->
            dirs.map { it.resolve("build.gradle.kts") }.filter { Files.isRegularFile(it) }.toList()
        }.filter { it.parent.fileName.toString() != "tools" }
            .filter { stripComments(it.readText()).contains("project(\":tools\")") }
            .map { "${rootDir.relativize(it).toString().replace('\\', '/')}: depends on :tools" }
        assertNone(hits)
    }

    private fun assertNone(violations: List<String>) {
        if (violations.isNotEmpty()) fail(violations.sorted().joinToString("\n", prefix = "Architecture violations:\n"))
        assertTrue(violations.isEmpty())
    }

    private fun String.relative(): String = rootDir.relativize(Path.of(this)).toString().replace('\\', '/')

    private companion object {
        /** Tests run in cli/; the repository root is its parent. */
        val rootDir: Path = Path.of("").toAbsolutePath().let { if (it.resolve("settings.gradle.kts").exists()) it else it.parent }

        /** Strings first, so that "http://..." is not taken for a comment. */
        private val codeTokens = Regex("\"\"\"[\\s\\S]*?\"\"\"|\"(?:\\\\.|[^\"\\\\\n])*\"|/\\*[\\s\\S]*?\\*/|//[^\n]*")

        /** Removes line and block comments (not strings), so that documentation may name forbidden calls. */
        fun stripComments(code: String): String =
            codeTokens.replace(code) { if (it.value.startsWith("/")) "" else it.value }
    }
}
