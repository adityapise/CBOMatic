package dev.cbomatic.outputs.csv

import dev.cbomatic.outputs.Fx
import dev.cbomatic.outputs.TestCsv
import dev.cbomatic.outputs.appendixt.AppendixTCsv
import dev.cbomatic.outputs.findings.FindingsCsv
import dev.cbomatic.outputs.sanitise.Sanitiser
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test

class CsvWriterBytesTest {
    private fun utf8(s: String) = s.toByteArray(Charsets.UTF_8)
    private val bom = byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte())

    @Test
    fun `starts with BOM and ends every record with CR LF`() {
        val bytes = CsvWriter.encode(listOf(listOf("a", "b"), listOf("c")))
        assertContentEquals(bom + utf8("a,b\r\nc\r\n"), bytes)
    }

    @Test
    fun `empty row is an empty record and one-cell rows have no trailing comma`() {
        val bytes = CsvWriter.encode(listOf(listOf("# x"), emptyList(), listOf("# F1: y")))
        assertContentEquals(bom + utf8("# x\r\n\r\n# F1: y\r\n"), bytes)
    }

    @Test
    fun `quotes and commas are quoted per RFC 4180`() {
        val bytes = CsvWriter.encode(listOf(listOf("a,b", "say \"hi\"", "plain", "")))
        assertContentEquals(bom + utf8("\"a,b\",\"say \"\"hi\"\"\",plain,\r\n"), bytes)
    }

    @Test
    fun `multi-line cell uses CR LF inside the quotes`() {
        val bytes = CsvWriter.encode(listOf(listOf("l1\nl2\rl3\r\nl4", "x")))
        assertContentEquals(bom + utf8("\"l1\r\nl2\r\nl3\r\nl4\",x\r\n"), bytes)
        assertEquals(listOf(listOf("l1\r\nl2\r\nl3\r\nl4", "x")), TestCsv.parse(bytes))
    }

    @Test
    fun `hostile cells get a leading quote and are quoted where needed`() {
        val cells = listOf("=1+1", "+cmd", "-2", "@x", "\tTAB", "\rCR", "=HYPERLINK(\"u\",\"a,b\")")
        val bytes = CsvWriter.encode(listOf(cells.map { Sanitiser.csvCell(it) }))
        val text = TestCsv.text(bytes)
        assertEquals("'=1+1,'+cmd,'-2,'@x,'\tTAB,\"'\r\nCR\",\"'=HYPERLINK(\"\"u\"\",\"\"a,b\"\")\"\r\n", text)
    }

    @Test
    fun `every line of every generated file ends with CR LF`() {
        val ctx = Fx.ctx()
        val files = CsvOutputs.all(ctx)
        assertEquals(
            listOf(
                "internal/${FindingsCsv.FILE_NAME}", "submission/certin-algorithms.csv", "submission/certin-certificates.csv",
                "submission/certin-keys.csv", "submission/certin-product.csv", "submission/certin-protocols.csv",
                "submission/${AppendixTCsv.FILE_NAME}",
            ),
            files.keys.toList(),
        )
        for ((name, bytes) in files) {
            assertContentEquals(bom, bytes.copyOfRange(0, 3), name)
            val text = TestCsv.text(bytes)
            assertTrue(text.endsWith("\r\n"), name)
            text.forEachIndexed { i, c ->
                if (c == '\n') assertTrue(i > 0 && text[i - 1] == '\r', "$name: bare LF at $i")
                if (c == '\r') assertTrue(i + 1 < text.length && text[i + 1] == '\n', "$name: bare CR at $i")
            }
        }
    }

    @Test
    fun `same Inventory twice gives identical bytes`() {
        val a = CsvOutputs.all(Fx.ctx())
        val b = CsvOutputs.all(Fx.ctx(Fx.inventory(Fx.allAssets().reversed())))
        assertEquals(a.keys, b.keys)
        a.forEach { (k, v) -> assertContentEquals(v, b.getValue(k), k) }
    }
}
