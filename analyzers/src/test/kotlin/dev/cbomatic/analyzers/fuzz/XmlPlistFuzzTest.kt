package dev.cbomatic.analyzers.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest

/** The XML property list reader, as [BinaryPlistFuzzTest]. */
class XmlPlistFuzzTest {
    @FuzzTest
    fun read(data: ByteArray) = checkPlist("<".toByteArray(), data)
}
