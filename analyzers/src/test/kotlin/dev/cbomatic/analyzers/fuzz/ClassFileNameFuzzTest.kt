package dev.cbomatic.analyzers.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.cbomatic.analyzers.jvm.ClassFileName
import kotlin.test.assertTrue

/** Class name reader of the AAR and JAR input: a legal name or null, never an exception. */
class ClassFileNameFuzzTest {
    @FuzzTest
    fun read(data: ByteArray) {
        val name = ClassFileName.read(data) ?: return
        assertTrue(name.isNotEmpty() && name.length <= data.size && name.none { it == '.' || it == ';' || it == '[' })
    }
}
