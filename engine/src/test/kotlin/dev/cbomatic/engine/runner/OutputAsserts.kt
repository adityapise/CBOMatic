package dev.cbomatic.engine.runner

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlin.test.assertFalse

object OutputAsserts {
    fun summary(out: Path): JsonObject = Json.parseToJsonElement(Files.readString(out.resolve(OutputPaths.SUMMARY))).jsonObject

    /** No absolute path, temp path or user folder in any file the tool wrote. */
    fun assertNoAbsolutePaths(out: Path, vararg forbidden: Path) {
        val files = Files.walk(out).use { s -> s.filter { Files.isRegularFile(it) }.toList() }
        for (f in files) {
            val text = Files.readString(f)
            for (p in forbidden) {
                val abs = p.toAbsolutePath().toString()
                listOf(abs, abs.replace('\\', '/'), abs.replace("\\", "\\\\")).forEach { form ->
                    assertFalse(text.contains(form, ignoreCase = true), "$f contains $form")
                }
            }
            assertFalse(Regex("[A-Za-z]:[\\\\/]").containsMatchIn(text), "$f contains a drive path")
            assertFalse(text.contains("/tmp/") || text.contains("cbomatic-"), "$f contains a temp path")
        }
    }
}
