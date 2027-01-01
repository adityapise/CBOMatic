package dev.cbomatic.cli

import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir

/** `init-supplement` is a v0.1 stub (Appendix I #7, A.6): the v0.2 notice and exit 2; no other v0.2 command exists. */
class InitSupplementStubTest {
    @TempDir
    lateinit var dir: Path

    @Test
    fun `prints the v0_2 notice and exits 2`() {
        val (code, rec, _) = CliFx.plan(dir, "init-supplement")
        assertEquals(2, code)
        assertEquals(listOf("init-supplement arrives in v0.2; copy examples/supplement.example.yaml"), rec.outLines)
        assertTrue(rec.errText.isEmpty())
    }

    @Test
    fun `other v0_2 commands do not exist (usage error CBM-E012)`() {
        for (cmd in listOf("init", "diff", "verify-match", "compare", "scan-batch", "verify", "aggregate")) {
            val (code, rec, _) = CliFx.plan(dir, cmd)
            assertEquals(2, code, cmd)
            assertTrue(rec.errText.startsWith("CBM-E012"), rec.errText)
        }
    }

    @Test
    fun `version prints five lines`() {
        val (code, rec, _) = CliFx.plan(dir, "version")
        assertEquals(0, code)
        val lines = rec.outLines
        assertEquals(5, lines.size, lines.toString())
        assertTrue(lines[0].startsWith("CBOMatic "))
        assertEquals("rule pack default 2027.01.0 (2027-01-01)", lines[1])
        assertTrue(lines[2].matches(Regex("pin-db \\d{4}-\\d{2}-\\d{2}")), lines[2])
        assertTrue(lines[3].matches(Regex("cryptography-defs \\d{4}-\\d{2}-\\d{2}")), lines[3])
        assertEquals("identity scheme 1", lines[4])
    }

    @Test
    fun `policy list and show`() {
        val (code, rec, _) = CliFx.plan(dir, "policy", "list")
        assertEquals(0, code)
        assertEquals("pack default 2027.01.0 (2027-01-01, review by 2027-06-26)", rec.outLines.first())
        val ids = rec.outLines.drop(1).map { it.substringBefore(' ') }
        assertEquals(ids.sorted(), ids)
        assertTrue(rec.outLines.any { it.startsWith("QV-RSA ") && it.contains("QUANTUM_VULNERABLE") && it.contains("vendor-plan") && it.endsWith("enabled") })
        val (showCode, show, _) = CliFx.plan(dir, "policy", "show", "QV-RSA")
        assertEquals(0, showCode)
        assertEquals("  - id: QV-RSA", show.outLines.first())
        assertTrue(show.outLines.none { it.contains("- id: ") && !it.contains("QV-RSA") }, show.outLines.toString())
        val sources = show.outLines.indexOf("sources:")
        assertTrue(sources > 0)
        assertTrue(show.outLines.drop(sources + 1).any { it.contains("NIST Transition Timelines of 30 Dec 2026") })
    }

    @Test
    fun `validate accepts a valid CBOM`() {
        val bom = dir.resolve("cbom.cdx.json")
        Files.writeString(bom, "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.7\",\"version\":1}")
        val (code, rec, _) = CliFx.plan(dir, "validate", "cbom.cdx.json")
        assertEquals(0, code, rec.errText)
        assertEquals(listOf("VALID cbom.cdx.json (CycloneDX 1.7.2 schemas)"), rec.outLines)
        Files.writeString(bom, "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.7\",\"version\":\"one\"}")
        val (bad, badRec, _) = CliFx.plan(dir, "validate", "cbom.cdx.json")
        assertEquals(1, bad)
        assertEquals("INVALID cbom.cdx.json", badRec.outLines.first())
    }
}
