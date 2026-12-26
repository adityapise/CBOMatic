package dev.cbomatic.analyzers.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.cbomatic.analyzers.material.JsText
import kotlin.test.assertTrue

/** §10 #13 JS unescaper: any text is prepared without an exception and never grows. */
class JsFuzzTest {
    @FuzzTest
    fun prepare(data: ByteArray) {
        val src = String(data, Charsets.UTF_8)
        assertTrue(JsText.prepare(src).length <= src.length)
    }
}
