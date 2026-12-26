package dev.cbomatic.engine.ingest

import dev.cbomatic.api.InputKind
import dev.cbomatic.engine.ingest.IngestTestSupport.limits
import dev.cbomatic.engine.ingest.IngestTestSupport.write
import dev.cbomatic.fixtures.ZipBuilder
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import org.junit.jupiter.api.io.TempDir

/** Raw container reads for the APK Signing Block (§5.4; owner, 19 Dec 2026). */
class RawReadTest {
    @TempDir
    lateinit var dir: Path

    @Test
    fun `top-level archive gives its file bytes, module folders give none`() {
        val path = write(dir, ZipBuilder().add("base/manifest/AndroidManifest.xml", ByteArray(10)).add("BundleConfig.pb", ByteArray(3)), "a.aab")
        val file = Files.readAllBytes(path)
        ZipArchive.open(path, limits()).use { z ->
            val v = ZipArtifactView(InputKind.AAB, "a.aab", "00", listOf(ContainerRef("", z, ""), ContainerRef("base/", z, "base/")), emptySet())
            assertEquals(file.size.toLong(), v.rawSize(""))
            assertNull(v.rawSize("base/"))
            assertNull(v.rawSize("nope"))
            val buf = ByteArray(30)
            var got = 0
            while (got < buf.size) got += v.readRaw("", file.size - 30L + got, buf, got, buf.size - got)
            assertContentEquals(file.copyOfRange(file.size - 30, file.size), buf)
            assertEquals(-1, v.readRaw("", file.size.toLong(), buf, 0, 1))
            assertFailsWith<IllegalArgumentException> { v.readRaw("base/", 0, buf, 0, 1) }
        }
    }
}
