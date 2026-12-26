package dev.cbomatic.tools.iana

import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.junit.jupiter.api.io.TempDir

/** A.13: the IANA cipher-suite generator on a small fixture copy of `tls-parameters-4.csv` (never the network). */
class IanaGeneratorTest {
    private val fixture: ByteArray = requireNotNull(javaClass.getResourceAsStream("/iana/tls-parameters-4-fixture.csv")).readBytes()

    @Test
    fun `keeps single-value TLS rows, drops ranges, Unassigned and Reserved, sorts by code`() {
        val s = IanaGenerator.suites(fixture.toString(Charsets.UTF_8))
        assertEquals(listOf("0x0000", "0x000A", "0x00FF", "0x1301", "0xC02B"), s.map { it.code })
        assertEquals("TLS_AES_128_GCM_SHA256", s.single { it.code == "0x1301" }.name)
        assertEquals("Y", s.single { it.code == "0xC02B" }.recommended)
    }

    @Test
    fun `quoted fields with commas and line breaks are parsed`() {
        assertEquals(listOf(listOf("a,b", "c\"d", "e\nf"), listOf("g")), Csv.parse("\"a,b\",\"c\"\"d\",\"e\nf\"\r\ng\r\n"))
    }

    @Test
    fun `two runs give identical bytes, LF, final newline, source hash line`(@TempDir tmp: Path) {
        val src = tmp.resolve("in.csv").also { Files.write(it, fixture) }
        val a = tmp.resolve("a.csv")
        val b = tmp.resolve("b.csv")
        IanaGenerator.write(src, a)
        IanaGenerator.write(src, b)
        assertContentEquals(Files.readAllBytes(a), Files.readAllBytes(b))
        val text = Files.readString(a)
        assertFalse('\r' in text)
        assertTrue(text.endsWith("\n"))
        val lines = text.lines()
        assertTrue(lines[0].matches(Regex("^# source: IANA tls-parameters-4\\.csv sha256=[0-9a-f]{64}$")))
        assertEquals(IanaGenerator.HEADER, lines[1])
        assertEquals("0x1301,TLS_AES_128_GCM_SHA256,Y,Y", lines.single { it.startsWith("0x1301") })
    }

    @Test
    fun `a CSV without the registry header is refused`() {
        assertFailsWith<IllegalArgumentException> { IanaGenerator.suites("a,b\n1,2\n") }
    }
}
