package dev.cbomatic.engine.ingest

import dev.cbomatic.api.InputKind
import dev.cbomatic.engine.ingest.IngestTestSupport.open
import dev.cbomatic.engine.ingest.IngestTestSupport.rejected
import dev.cbomatic.engine.ingest.IngestTestSupport.write
import dev.cbomatic.fixtures.ZipBuilder
import dev.cbomatic.fixtures.ZipBuilder.Companion.AXML
import java.nio.file.Path
import org.junit.jupiter.api.io.TempDir
import kotlin.test.Test
import kotlin.test.assertEquals

/** One test per A.19 input-kind row. */
class InputKindTest {
    @TempDir
    lateinit var dir: Path

    private fun kind(z: ZipBuilder, name: String = "in.zip"): InputKind? = open(write(dir, z, name)).use { it.result.kind }

    private fun detected(z: ZipBuilder, name: String): InputKind =
        ZipArchive.open(write(dir, z, name), IngestTestSupport.limits()).use { InputKindDetector.detect(it) }

    /** AAR and JAR scanning is off in v0.1.2; this opens it for one block. */
    private fun withLibraries(block: () -> Unit) {
        InputKindDetector.scanLibraries = true
        try {
            block()
        } finally {
            InputKindDetector.scanLibraries = false
        }
    }

    @Test
    fun `AAB - BundleConfig_pb and a module manifest`() {
        val z = ZipBuilder().add("BundleConfig.pb", byteArrayOf(1)).add("base/manifest/AndroidManifest.xml", byteArrayOf(10, 1))
            .add("base/dex/classes.dex", ByteArray(8))
        assertEquals(InputKind.AAB, kind(z, "app.aab"))
    }

    @Test
    fun `APKS - toc_pb and APK entries`() {
        val z = ZipBuilder().add("toc.pb", byteArrayOf(1)).add("splits/base-master.apk", ZipBuilder.minimalApk().build(), ZipBuilder.STORED)
        assertEquals(InputKind.APKS, kind(z, "app.apks"))
    }

    @Test
    fun `APK - binary manifest at the root, whatever the file name`() {
        assertEquals(InputKind.APK, kind(ZipBuilder.minimalApk(), "renamed.zip"))
    }

    @Test
    fun `IPA - Payload app folder is CBM-E001`() {
        rejected(write(dir, ZipBuilder().add("Payload/Bank.app/Info.plist", byteArrayOf(1)), "x.ipa"), "CBM-E001", "INPUT-IPA")
    }

    @Test
    fun `XAPK - manifest_json and root APKs without toc_pb is CBM-E003`() {
        val z = ZipBuilder().add("manifest.json", "{}".toByteArray()).add("com.bank.apk", ZipBuilder.minimalApk().build())
        rejected(write(dir, z, "x.xapk"), "CBM-E003", "INPUT-XAPK")
    }

    @Test
    fun `AAR - text manifest and classes_jar, and a damaged one is CBM-E002`() {
        val z = ZipBuilder().add("AndroidManifest.xml", "<manifest/>".toByteArray()).add("classes.jar", ByteArray(10))
        rejected(write(dir, z, "lib.aar"), "CBM-E002", "INPUT-AAR")
        withLibraries {
            assertEquals(InputKind.AAR, detected(z, "lib.aar"))
            rejected(write(dir, z, "lib.aar"), "CBM-E002", "ZIP-NO-EOCD")
        }
    }

    @Test
    fun `JAR - class files and no manifest, and one without a real class is CBM-E002`() {
        val z = ZipBuilder().add("com/bank/A.class", ByteArray(10))
        rejected(write(dir, z, "lib.jar"), "CBM-E002", "INPUT-JAR")
        withLibraries {
            assertEquals(InputKind.JAR, detected(z, "lib.jar"))
            rejected(write(dir, z, "lib.jar"), "CBM-E002", "LIB-NO-CLASSES")
        }
    }

    @Test
    fun `other zip, text manifest without classes_jar, or not a zip is CBM-E008`() {
        rejected(write(dir, ZipBuilder().add("readme.txt", "hi".toByteArray()), "a.zip"), "CBM-E008", "INPUT-UNKNOWN")
        rejected(write(dir, ZipBuilder().add("AndroidManifest.xml", "<manifest/>".toByteArray()), "b.apk"), "CBM-E008", "INPUT-UNKNOWN")
        rejected(write(dir, "just text, no zip at all".toByteArray(), "c.apk"), "CBM-E008", "ZIP-NO-EOCD")
        rejected(write(dir, ByteArray(5), "d.apk"), "CBM-E008", "ZIP-NO-EOCD")
    }

    @Test
    fun `missing or unreadable input is CBM-E007`() {
        rejected(dir.resolve("absent.apk"), "CBM-E007", "INPUT-MISSING")
        rejected(dir, "CBM-E007", "INPUT-MISSING")
    }

    @Test
    fun `order - an AAB that also has a root APK manifest is an AAB`() {
        val z = ZipBuilder().add("AndroidManifest.xml", AXML).add("BundleConfig.pb", byteArrayOf(1))
            .add("base/manifest/AndroidManifest.xml", byteArrayOf(10))
        assertEquals(InputKind.AAB, kind(z))
    }
}
