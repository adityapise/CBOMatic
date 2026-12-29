package dev.cbomatic.cli

import dev.cbomatic.fixtures.ZipBuilder
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir

/** v0.1.2 refuses AAR and JAR files as v0.1.1 did (REL12), here through the installed launcher, as a user runs it. */
class LibraryRefusalTest {
    @TempDir
    lateinit var dir: Path

    private val line = "CBM-E002 - AAR/JAR files cannot be scanned yet; this arrives in v0.2. " +
        "Scan your SDK inside a host app with --subject-packages (docs/sdk-in-host.md)"

    @Test
    fun `an AAR and a JAR are refused with the message of v0_1_1`() {
        val jar = ZipBuilder().add("com/bank/A.class", ByteArray(64)).build()
        val aar = ZipBuilder().add("AndroidManifest.xml", "<manifest/>".toByteArray()).add("classes.jar", jar).build()
        for ((name, bytes) in listOf("lib.jar" to jar, "sdk.aar" to aar)) {
            Files.write(dir.resolve(name), bytes)
            val run = InstalledCli(dir).run("scan", name, "-o", "out-$name")
            assertEquals(2, run.code, run.stderr)
            assertTrue(run.stderr.lines().any { it.startsWith(line) }, run.stderr)
            assertFalse(Files.exists(dir.resolve("out-$name")), name)
        }
    }

    @Test
    fun `the help does not name AAR or JAR input`() {
        val (code, rec, _) = CliFx.plan(dir, "scan", "--help")
        assertEquals(0, code)
        val help = rec.out.toString()
        assertFalse(Regex("\\b(AAR|JAR)\\b").containsMatchIn(help), help)
    }
}
