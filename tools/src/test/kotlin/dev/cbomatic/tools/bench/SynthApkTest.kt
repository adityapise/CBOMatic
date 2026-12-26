package dev.cbomatic.tools.bench

import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class SynthApkTest {
    private val tiny = SynthApk.Spec(dexFiles = 2, classesPerDex = 3, methodsPerClass = 4, blocksPerMethod = 2, assetSizes = listOf(100, 2000, 64, 64, 64, 64, 64, 64, 64))

    private fun apk(spec: SynthApk.Spec = tiny): ByteArray = ByteArrayOutputStream().also { SynthApk.write(spec, it) }.toByteArray()

    private fun entries(apk: ByteArray): List<Pair<ZipEntry, ByteArray>> = ZipInputStream(ByteArrayInputStream(apk)).use { z ->
        generateSequence { z.nextEntry }.map { it to z.readAllBytes() }.toList()
    }

    @Test
    fun `two runs give the same bytes`() {
        assertContentEquals(apk(), apk())
    }

    @Test
    fun `the APK has a binary manifest, multidex DEX files and magic-tagged stored assets`() {
        val e = entries(apk())
        assertEquals(
            listOf("AndroidManifest.xml", "classes.dex", "classes2.dex") + (0 until 9).map { i ->
                "assets/synth/media_%02d.%s".format(i, listOf("png", "jpg", "ogg", "webp", "mp4", "tflite", "db", "pdf", "png")[i])
            },
            e.map { it.first.name },
        )
        assertTrue(e.all { it.first.method == ZipEntry.STORED })
        val manifest = e[0].second
        assertEquals(listOf<Byte>(3, 0, 8, 0), manifest.take(4)) // RES_XML_TYPE chunk header
        assertEquals(listOf(100, 2000, 64, 64, 64, 64, 64, 64, 64), e.drop(3).map { it.second.size })
        assertEquals(listOf(0x89.toByte(), 'P'.code.toByte()), e[3].second.take(2))
        assertEquals("TFL3", String(e[8].second, 4, 4, Charsets.US_ASCII))
    }

    @Test
    fun `every generated method calls a JCA factory`() {
        val e = entries(apk())
        val dex = DexBackedDexFile(Opcodes.forApi(26), e[1].second)
        val classes = dex.classes.map { it.type }.sorted()
        assertEquals(listOf("Ldev/cbomatic/synth/MainActivity;") + (0 until 3).map { "Ldev/cbomatic/synth/d0/C%04d;".format(it) }, classes)
        val methods = dex.classes.flatMap { it.methods }
        assertEquals(12, methods.size)
        methods.forEach { m ->
            val calls = m.implementation!!.instructions.mapNotNull { (it as? ReferenceInstruction)?.reference?.toString() }
            assertTrue(calls.any { it.endsWith("->getInstance(Ljava/lang/String;)" + it.substringBefore("->")) }, "${m.name}: $calls")
        }
        val strings = methods.flatMap { m -> m.implementation!!.instructions.mapNotNull { (it as? ReferenceInstruction)?.reference?.toString() } }
        assertTrue("AES/ECB/PKCS5Padding" in strings && "SHA-1" in strings, "$strings")
    }

    @Test
    fun `the reference spec is about 150 MB`() {
        val assets = SynthApk.REFERENCE.assetSizes.sumOf { it.toLong() }
        assertEquals(100L shl 20, assets)
    }

    @Test
    fun `reference lock lines parse and comments are skipped`() {
        val lock = ReferenceLock.parse("# comment\n\n" + "ab".repeat(32) + "  12  bench/x.apk\n")
        assertEquals(listOf(ReferenceLock("ab".repeat(32), 12, "bench/x.apk")), lock)
    }
}
