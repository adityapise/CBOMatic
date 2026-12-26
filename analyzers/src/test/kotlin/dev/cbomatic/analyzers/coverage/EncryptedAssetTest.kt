package dev.cbomatic.analyzers.coverage

import dev.cbomatic.analyzers.coverage.CoverageTestSupport.KIB
import dev.cbomatic.analyzers.coverage.CoverageTestSupport.MIB
import dev.cbomatic.analyzers.coverage.CoverageTestSupport.apk
import dev.cbomatic.analyzers.coverage.CoverageTestSupport.ascii
import dev.cbomatic.analyzers.coverage.CoverageTestSupport.facts
import dev.cbomatic.analyzers.coverage.CoverageTestSupport.knowledge
import dev.cbomatic.analyzers.coverage.CoverageTestSupport.manifests
import dev.cbomatic.analyzers.coverage.CoverageTestSupport.model
import dev.cbomatic.analyzers.coverage.CoverageTestSupport.random
import dev.cbomatic.analyzers.coverage.CoverageTestSupport.run
import dev.cbomatic.analyzers.coverage.CoverageTestSupport.thresholds
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageNotes
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.KnownProtector
import dev.cbomatic.engine.coverage.CoverageCalculator
import dev.cbomatic.fixtures.android.DexBuilder
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** A.15 `HIGH-ENTROPY-ASSET` (note only) and `ENCRYPTED-CODE-SUSPECTED` (code, not analysed); Appendix I #8. */
class EncryptedAssetTest {
    private val dexSize = 100_000

    private fun loaderDex(): ByteArray = DexBuilder.dex(
        DexBuilder.cls(
            "Lcom/example/app/Main;",
            body = """
                new-instance v0, Ldalvik/system/InMemoryDexClassLoader;
                const/4 v1, 0x0
                invoke-direct {v0, v1, v1}, Ldalvik/system/InMemoryDexClassLoader;-><init>(Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V
                return-void
            """,
        ),
    )

    @Test
    fun `20 MB of WebP, MP4 and TFLite assets and no protector - FULL, no encrypted-code signal`() {
        val size = 7 * MIB
        val files = mapOf(
            "classes.dex" to ByteArray(dexSize),
            "assets/banner.webp" to random(size, 1, ascii("RIFF")),
            "assets/intro.mp4" to random(size, 2, byteArrayOf(0, 0, 0, 0x20) + ascii("ftyp")),
            "assets/model.tflite" to random(size, 3, byteArrayOf(0x1C, 0, 0, 0) + ascii("TFL3")),
        )
        val r = run(apk(files))
        assertEquals(emptyList(), r.evidence.highEntropyAssets)
        assertEquals(CoverageLevel.FULL, r.coverage.level)
        assertFalse(r.coverage.signals.any { it.code == CoverageCalculator.HIGH_ENTROPY_ASSET || it.code == CoverageCalculator.ENCRYPTED_CODE })
        assertEquals(dexSize.toLong(), r.coverage.codeBytesTotal)
    }

    @Test
    fun `high-entropy unknown asset alone - INFO note, not code`() {
        val r = run(apk(mapOf("classes.dex" to ByteArray(dexSize), "assets/blob.bin" to random(2 * MIB))))
        assertEquals(listOf("assets/blob.bin"), r.evidence.highEntropyAssets.map { it.entry })
        val note = r.coverage.signals.single { it.code == CoverageCalculator.HIGH_ENTROPY_ASSET }
        assertEquals(null, note.affects)
        assertFalse(r.coverage.signals.any { it.code == CoverageCalculator.ENCRYPTED_CODE })
        assertEquals(CoverageLevel.FULL, r.coverage.level)
        assertEquals(dexSize.toLong(), r.coverage.codeBytesTotal)
    }

    @Test
    fun `high-entropy unknown asset and an InMemoryDexClassLoader call - counts as code, not analysed`() {
        val dex = loaderDex()
        val asset = random(2 * MIB)
        val r = run(apk(mapOf("classes.dex" to dex, "assets/payload.dat" to asset)), manifests = manifests("" to model(app = "com.example.app.Main")), runDex = true)
        assertEquals(listOf("classes.dex"), r.evidence.dexLoaderEntries)
        val c = r.coverage
        assertTrue(c.signals.any { it.code == CoverageCalculator.ENCRYPTED_CODE && it.entries == listOf("assets/payload.dat") })
        assertTrue(c.signals.any { it.code == CoverageCalculator.DYNAMIC_LOAD })
        assertEquals(dex.size.toLong() to dex.size.toLong() + asset.size, c.codeBytesAnalysed to c.codeBytesTotal)
        assertTrue(CoverageNotes.ENCRYPTED_CODE in c.notAnalysed)
        assertEquals(CoverageLevel.MINIMAL, c.level, "almost all code bytes are the encrypted asset")
    }

    @Test
    fun `a named protector makes the asset code too - the rule only adds a name`() {
        val k = knowledge.copy(protectors = listOf(KnownProtector("acme-shield", nativeLibs = listOf("libacme*.so"), source = "test", licence = "own")))
        val files = mapOf("classes.dex" to ByteArray(dexSize), "res/raw/vault" to random(512 * KIB), "lib/arm64-v8a/libacmeguard.so" to ByteArray(100))
        val r = run(apk(files), k = k)
        assertEquals(listOf("acme-shield"), r.evidence.protectorNames)
        assertTrue(r.coverage.signals.any { it.code == "PROTECTOR-NAMED:acme-shield" })
        assertEquals(dexSize.toLong() + 512 * KIB, r.coverage.codeBytesTotal)
        assertEquals(listOf("acme-shield"), CoverageNotes.protectorNames(r.coverage))
    }

    @Test
    fun `missing manifest classes also make the asset code`() {
        val r = run(apk(mapOf("classes.dex" to ByteArray(dexSize), "assets/x.jar" to random(MIB))), manifests = manifests("" to model(app = "com.packer.StubApp")))
        assertTrue(r.coverage.signals.any { it.code == CoverageCalculator.ENCRYPTED_CODE })
        assertTrue(r.coverage.signals.any { it.code == CoverageCalculator.MANIFEST_CLASSES_MISSING })
    }

    @Test
    fun `size, folder and suffix rules - strictly larger than 64 KiB, under assets or res raw, never dex`() {
        val min = thresholds.highEntropyAssetMinBytes
        fun e(path: String, size: Long) = EntryRef("", path, size, size, 0, 0)
        assertFalse(EncryptedAssets.isCandidate(e("assets/a.bin", 64L * KIB), min))
        assertTrue(EncryptedAssets.isCandidate(e("assets/a.bin", 64L * KIB + 1), min))
        assertTrue(EncryptedAssets.isCandidate(e("res/raw/a", 70_000), min))
        assertFalse(EncryptedAssets.isCandidate(e("res/drawable/a.png", 70_000), min))
        assertFalse(EncryptedAssets.isCandidate(e("assets/plugin.dex", 70_000), min))
        assertFalse(EncryptedAssets.isCandidate(e("lib/x86/a.so", 70_000), min))
    }

    @Test
    fun `entropy threshold - text and repeated bytes stay below 7_9`() {
        val text = ("The quick brown fox jumps over the lazy dog. ".repeat(30_000)).toByteArray()
        assertFalse(EncryptedAssets.isHighEntropy(text.copyOf(MIB), thresholds.highEntropyAssetBits))
        assertFalse(EncryptedAssets.isHighEntropy(ByteArray(MIB), thresholds.highEntropyAssetBits))
        assertTrue(EncryptedAssets.isHighEntropy(random(MIB), thresholds.highEntropyAssetBits))
        assertEquals(8.0, EncryptedAssets.entropy(ByteArray(256) { it.toByte() }), 1e-9)
    }

    @Test
    fun `every magic of the A15 union list is known`() {
        val heads = mapOf(
            "PNG" to byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A),
            "JPEG" to byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte()),
            "WebP/RIFF" to ascii("RIFF"), "GIF" to ascii("GIF89a"), "MP4" to byteArrayOf(0, 0, 0, 0x18) + ascii("ftyp"), "Ogg" to ascii("OggS"),
            "MP3 ID3" to ascii("ID3"), "MP3 frame" to byteArrayOf(0xFF.toByte(), 0xFB.toByte()), "ZIP" to byteArrayOf(0x50, 0x4B, 0x03, 0x04),
            "gzip" to byteArrayOf(0x1F, 0x8B.toByte()), "xz" to byteArrayOf(0xFD.toByte(), 0x37, 0x7A, 0x58, 0x5A, 0x00), "bzip2" to ascii("BZh9"),
            "zstd" to byteArrayOf(0x28, 0xB5.toByte(), 0x2F, 0xFD.toByte()), "7z" to byteArrayOf(0x37, 0x7A, 0xBC.toByte(), 0xAF.toByte(), 0x27, 0x1C),
            "Brotli-framed" to byteArrayOf(0xCE.toByte(), 0xB2.toByte(), 0xCF.toByte(), 0x81.toByte()),
            "TTF" to byteArrayOf(0, 1, 0, 0), "OTF" to ascii("OTTO"), "WOFF" to ascii("wOFF"), "WOFF2" to ascii("wOF2"), "PDF" to ascii("%PDF-1.7"),
            "TFLite" to byteArrayOf(0x1C, 0, 0, 0) + ascii("TFL3"), "FlatBuffers" to byteArrayOf(0x10, 0, 0, 0) + ascii("BFBS"),
            "SQLite" to ascii("SQLite format 3") + byteArrayOf(0),
        )
        heads.forEach { (name, head) ->
            val b = random(4096, 11, head)
            assertTrue(EncryptedAssets.Magic.known(b), name)
        }
        // Random bytes with a chosen non-magic head stay unknown.
        assertFalse(EncryptedAssets.Magic.known(random(4096, 11, byteArrayOf(0x13, 0x37, 0x42, 0x24, 0x99.toByte(), 0x01, 0x02, 0x03))))
    }

    @Test
    fun `a dex file under assets is never an encrypted asset - it is off-chain DEX`() {
        val r = run(apk(mapOf("classes.dex" to ByteArray(dexSize), "assets/secret.dex" to random(MIB))), dex = listOf(facts("classes.dex")))
        assertEquals(emptyList(), r.evidence.highEntropyAssets)
    }
}
