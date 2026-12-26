package dev.cbomatic.cli

import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir

/** FIX05: `cbomatic --version` and `cbomatic -V` print exactly what `cbomatic version` prints. */
class VersionFlagTest {
    @TempDir
    lateinit var dir: Path

    @Test
    fun `--version and -V are the version command`() {
        val (code, expected, _) = CliFx.plan(dir, "version")
        assertEquals(0, code)
        assertEquals(5, expected.outLines.size)
        assertTrue(expected.outLines.first().startsWith("CBOMatic "))
        for (flag in listOf("--version", "-V")) {
            val (c, rec, _) = CliFx.plan(dir, flag)
            assertEquals(0 to expected.out.toString(), c to rec.out.toString(), flag)
            assertEquals("", rec.errText, flag)
        }
    }

    @Test
    fun `-V after a command stays a usage error`() {
        val (code, rec, _) = CliFx.plan(dir, "scan", "app.apk", "-V")
        assertEquals(2, code)
        assertTrue(rec.errText.startsWith("CBM-E012"), rec.errText)
    }
}
