package dev.cbomatic.engine.ingest

import com.android.aapt.Resources.XmlNode
import com.android.bundle.Config.BundleConfig
import com.google.protobuf.CodedInputStream
import com.google.protobuf.InvalidProtocolBufferException
import dev.cbomatic.fixtures.PbBuilder
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class ProtoGenerationTest {
    @Test
    fun `toc_pb built with the generated classes lists every variant's APKs`() {
        val toc = PbBuilder.toc(listOf("splits/base-master.apk", "splits/base-xxhdpi.apk"), listOf("splits/base-master_2.apk"))
        assertEquals(listOf("splits/base-master.apk", "splits/base-master_2.apk", "splits/base-xxhdpi.apk"), TocCheck.apkPaths(toc, IngestTestSupport.limits()))
        assertNull(TocCheck.apkPaths(PbBuilder.truncated(toc), IngestTestSupport.limits()))
    }

    @Test
    fun `toc_pb is held to the message and entry limits`() {
        val bomb = assertFailsWith<ZipLimitException> { TocCheck.apkPaths(PbBuilder.messageBomb(1, 100), IngestTestSupport.limits("max-pb-messages" to "50")) }
        assertEquals("LIMIT-PB-MESSAGES", bomb.code)
        val paths = PbBuilder.toc((1..11).map { "splits/s$it.apk" })
        assertEquals("LIMIT-ENTRIES", assertFailsWith<ZipLimitException> { TocCheck.apkPaths(paths, IngestTestSupport.limits("max-entries" to "10")) }.code)
    }

    @Test
    fun `BundleConfig_pb round-trips`() {
        assertEquals("1.18.3", BundleConfig.parseFrom(PbBuilder.bundleConfig()).bundletool.version)
    }

    @Test
    fun `the recursion limit of 64 stops a deep aapt2 XML tree`() {
        fun parse(b: ByteArray) = XmlNode.parseFrom(CodedInputStream.newInstance(b).apply { setRecursionLimit(TocCheck.RECURSION_LIMIT) })
        parse(PbBuilder.deepXml(20))
        assertFailsWith<InvalidProtocolBufferException> { parse(PbBuilder.deepXml(100)) }
    }

    @Test
    fun `vendored proto files match proto README`() {
        val root = generateSequence(Path.of("").toAbsolutePath()) { it.parent }.first { Files.exists(it.resolve("proto/README.md")) }
        val readme = Files.readString(root.resolve("proto/README.md"))
        val rows = Regex("^\\| `([^`]+)` \\|.*\\| `([0-9a-f]{64})` \\|$", RegexOption.MULTILINE).findAll(readme).map { it.groupValues[1] to it.groupValues[2] }.toList()
        assertEquals(7, rows.size, "README rows")
        for ((file, sha) in rows) {
            val bytes = Files.readAllBytes(root.resolve("proto/src/main/proto").resolve(file))
            assertEquals(sha, MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }, file)
        }
    }
}
