package dev.cbomatic.outputs.findings

import dev.cbomatic.outputs.Fx
import dev.cbomatic.outputs.TestCsv
import dev.cbomatic.outputs.csv.Footnote
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test

class FindingsCsvTest {
    private val rows = TestCsv.parse(FindingsCsv.write(Fx.ctx()))
    private val data = TestCsv.data(rows)

    @Test
    fun `header is the A7 findings header`() {
        assertEquals(
            "bomRef,Asset name,Status,Quantum status,RSA today,Severity,Vendor action,Rule ID,CWE,Owner,Usage,Confidence,Coverage,Evidence,What to do",
            rows[2].joinToString(","),
        )
    }

    @Test
    fun `one row per rule hit, sorted by asset name then hit order, with quantum status`() {
        assertEquals(
            listOf(
                listOf(Fx.HOSTILE, "UNKNOWN-ALG"), listOf(Fx.SECRET, "FIND-HARDCODED-KEY"), listOf(Fx.AES, "SYM-OK"),
                listOf(Fx.OKHTTP.ref, "LIB-OKHTTP-OLD"), listOf(Fx.RSA, "WEAK-RSA-1024"), listOf(Fx.RSA, "QV-RSA"),
            ),
            data.map { listOf(it[0], it[7]) },
        )
        val rsa = data.first { it[7] == "WEAK-RSA-1024" }
        assertEquals(
            listOf(
                Fx.RSA, "RSA-1024", "WEAK_NOW", "QUANTUM_VULNERABLE", "n/a", "HIGH", "vendor-now", "WEAK-RSA-1024", "CWE-326", "Example Bank", "CALLED", "HIGH",
                "FULL", "a.dex; b.dex; c.dex (+3 more)", "What to do for WEAK-RSA-1024, with a comma.",
            ),
            rsa,
        )
        val aes = data.first { it[7] == "SYM-OK" }
        assertEquals("classes.dex Lcom/example/bank/Crypto;->enc()V @10; classes2.dex @4", aes[13])
        assertEquals("Example Bank; okhttp", aes[9])
    }

    @Test
    fun `component notes are rows too`() {
        val note = data.first { it[7] == "LIB-OKHTTP-OLD" }
        assertEquals(listOf(Fx.OKHTTP.ref, "okhttp", "", "", "", "MEDIUM", "library-owner", "LIB-OKHTTP-OLD", "", "okhttp", "", "", "FULL", ""), note.dropLast(1))
    }

    @Test
    fun `secret rows carry no secret material`() {
        val secret = data.first { it[0] == Fx.SECRET }
        assertEquals("AES-128-bit-hardcoded-key", secret[1])
        assertEquals("classes.dex", secret[13])
    }

    @Test
    fun `no hits gives one explanatory row and footnotes stay last`() {
        val inv = Fx.inventory(Fx.allAssets().map { it.copy(ruleHits = emptyList()) }, notes = emptyList())
        val r = TestCsv.parse(FindingsCsv.write(Fx.ctx(inv)))
        val d = TestCsv.data(r)
        assertEquals(1, d.size)
        assertTrue(d[0][0].startsWith("No rule hits in analysed code (coverage: FULL, 97.40% of code bytes)."))
        assertEquals("FULL", d[0][12])
        assertEquals(Footnote.entries.map { listOf(it.row) }, r.takeLast(7))
    }
}
