package dev.cbomatic.cli

import dev.cbomatic.fixtures.ZipBuilder
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPairGenerator
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.io.TempDir

/** C14: a file with more keys than the limit is named in plain words, and the level and the exit code stay. */
class SkippedMaterialTest {
    @TempDir
    lateinit var dir: Path

    private val key: String = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair().public.encoded.let {
        "-----BEGIN PUBLIC KEY-----\n" + Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(it) + "\n-----END PUBLIC KEY-----\n"
    }

    private fun scan(keys: Int): Pair<Int, Path> {
        val cwd = Files.createDirectory(dir.resolve("k$keys"))
        Files.write(cwd.resolve("app.apk"), ZipBuilder.minimalApk().add("assets/<i>keys.pem", key.repeat(keys).toByteArray()).build())
        val (code, _) = CliFx.real(cwd, "scan", "app.apk", "--temp-dir", "tmp", "--fail-on", "critical")
        return code to cwd
    }

    private fun find(cwd: Path, name: String): String =
        Files.walk(cwd).use { w -> w.filter { it.fileName.toString() == name }.toList() }.single().let(Files::readString)

    private fun summary(cwd: Path) = Json.parseToJsonElement(find(cwd, "summary.json")).jsonObject

    @Test
    fun `1001 keys in one file are said to be not listed, with the same level and exit`() {
        val (atLimit, without) = scan(1000)
        val (above, with) = scan(1001)
        assertEquals(atLimit, above, "exit code")
        val level = { cwd: Path -> summary(cwd).getValue("coverage").jsonObject.getValue("level").jsonPrimitive.content }
        assertEquals(level(without), level(with))
        assertFalse("some may not be listed" in find(without, "report.md"))

        val note = "the file holds more keys, certificates or similar entries than the limit; some may not be listed"
        for (name in listOf("submission.html", "report.md", "READ-ME-FIRST.txt")) assertTrue(note in find(with, name), name)
        // The file name is escaped as each output needs it.
        assertTrue("assets/&lt;i&gt;keys.pem" in find(with, "submission.html"))
        assertFalse("assets/<i>keys.pem" in find(with, "submission.html"))
        // Markdown: an input-derived value stands in a code span, where nothing is markup.
        val outsideCode = find(with, "report.md").lines().map { it.replace(Regex("`[^`]*`"), "") }
        assertTrue(outsideCode.none { "keys.pem" in it }, outsideCode.filter { "keys.pem" in it }.toString())

        val json = summary(with)
        val signal = json.getValue("coverage").jsonObject.getValue("signals").jsonArray.map { it.jsonObject }
            .single { it.getValue("code").jsonPrimitive.content == "MATERIAL-TOO-MANY" }
        assertTrue(note in signal.getValue("detail").jsonPrimitive.content)
        val diagnostic = json.getValue("diagnostics").jsonArray.map { it.jsonObject }
            .single { it.getValue("code").jsonPrimitive.content == "MATERIAL-TOO-MANY" }
        assertTrue(diagnostic.getValue("meaning").jsonPrimitive.content.startsWith(note))
    }
}
