package dev.cbomatic.engine.runner

import dev.cbomatic.api.Confidence
import dev.cbomatic.api.Location
import dev.cbomatic.api.PrivateKeyFound
import dev.cbomatic.api.Usage
import dev.cbomatic.engine.attribute.ownerHint
import java.nio.file.Path
import org.junit.jupiter.api.io.TempDir
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** C12: when findings can be missing, the app's own place can be one of them, so nothing is marked. */
class BundledMarkCompletenessTest {
    @TempDir
    lateinit var dir: Path

    private fun key(file: String) =
        PrivateKeyFound(Location(file, null, 4), ownerHint(file), Usage.CONFIG, Confidence.HIGH, "material", "RSA", 2048, "c".repeat(64))

    private fun marked(name: String, cap: Int = 100, scanComplete: Boolean = true): Boolean {
        val results = ResultCollector(cap, 100)
        results.addFindings(listOf(key("lib/arm64-v8a/liba.so"), key("lib/arm64-v8a/libb.so")), FindingSource("material", "u"))
        return "cbomatic:storedOnly" in TailFx.write(results, dir.resolve(name), scanComplete = scanComplete).cbom
    }

    @Test
    fun `a complete scan marks`() = assertTrue(marked("all"))

    @Test
    fun `the findings cap leaves it unmarked`() = assertFalse(marked("capped", cap = 1))

    @Test
    fun `a failed or over-budget unit leaves it unmarked`() = assertFalse(marked("partial", scanComplete = false))
}
