package dev.cbomatic.analyzers.fuzz

import com.android.aapt.Resources.XmlNode
import com.code_intelligence.jazzer.junit.FuzzTest
import com.google.protobuf.InvalidProtocolBufferException
import dev.cbomatic.analyzers.manifest.PbXmlConvert
import dev.cbomatic.analyzers.tls.NscParser
import dev.cbomatic.analyzers.tls.TrustAnchor
import kotlin.test.assertEquals

/**
 * §10 #13 NSC parser. The parser reads the neutral XML tree, so the input is that tree as aapt2 protobuf: the mutator
 * then changes names, attributes and nesting, not container bytes. The parser declares no exception.
 */
class NscFuzzTest {
    @FuzzTest
    fun parse(data: ByteArray) {
        val root = try {
            PbXmlConvert.element(XmlNode.parseFrom(data), "nsc.xml") ?: return
        } catch (_: InvalidProtocolBufferException) {
            return
        }
        for (debuggable in listOf(false, true)) {
            val parser = NscParser(defaultCleartext = true, listOf(TrustAnchor(TrustAnchor.SYSTEM, null, false)), debuggable)
            assertEquals(parser.parse(root), parser.parse(root), "a second parse gives the same document")
        }
    }
}
