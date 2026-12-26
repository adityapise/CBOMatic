package dev.cbomatic.engine.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.cbomatic.engine.normalise.Norm
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * §10 #13 algorithm grammar. The input is text: line 1 the sink (`Cipher.getInstance`), line 2 the algorithm string,
 * then `key=value` parameters (`keySize=2048`). The normaliser declares no exception: nothing may be thrown. Its input is
 * an `ArgValue.Const`, at most 4096 bytes, so longer inputs are skipped (an invalid byte becomes a three-byte U+FFFD).
 */
class AlgFuzzTest {
    @FuzzTest
    fun parse(data: ByteArray) {
        if (String(data, Charsets.UTF_8).toByteArray(Charsets.UTF_8).size > MAX_CONST_BYTES) return
        val lines = String(data, Charsets.UTF_8).split('\n')
        val raw = lines.getOrElse(1) { "" }
        val params = lines.drop(2).filter { '=' in it }.associate { it.substringBefore('=') to it.substringAfter('=') }
        for (p in Norm.all(raw, lines[0], params)) {
            assertEquals(raw, p.raw, "the raw text is kept")
            assertTrue(p.base.isNotEmpty())
            assertTrue(Norm.identity(p).isNotEmpty())
        }
    }

    private companion object {
        const val MAX_CONST_BYTES = 4096
    }
}
