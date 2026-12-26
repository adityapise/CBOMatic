// zoo-media (DESIGN A.11, §10 #4 and #5): 20 MiB of WebP, MP4 and TFLite files, no protector. Expected coverage: FULL.
// Its signing block also holds the dependency-info block (§10 #5), which must not count as unknown.
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Random

plugins { alias(libs.plugins.android.application) }

android {
    namespace = "zoo.media"
    defaultConfig { applicationId = "dev.droidcbom.zoo.media" }
    dependenciesInfo { includeInApk = true }
}

/**
 * Writes files with real container headers and a payload that is as random as compressed media (>= 7.9 bits per byte).
 * Each random block repeats ten times, so the APK stays small (A.11: 6 MB per file). The names have no extension,
 * because the Android build stores .webp, .mp4 and .tflite files uncompressed.
 */
abstract class MediaAssets : DefaultTask() {
    @get:OutputDirectory
    abstract val out: DirectoryProperty

    @TaskAction
    fun write() {
        val random = Random(20260101L)
        repeat(40) { save("webp-%02d".format(it), webp(random, 128 * KIB)) }
        repeat(4) { save("mp4-%02d".format(it), mp4(random, 2560 * KIB)) }
        repeat(2) { save("tflite-%02d".format(it), tflite(random, 2560 * KIB)) }
    }

    private fun save(name: String, bytes: ByteArray) {
        out.file("media/$name").get().asFile.apply { parentFile.mkdirs() }.writeBytes(bytes)
    }

    private fun webp(r: Random, size: Int): ByteArray =
        file(r, size, ByteOrder.LITTLE_ENDIAN, 20) { ascii("RIFF").putInt(size - 8).ascii("WEBP").ascii("VP8L").putInt(size - 20) }

    private fun mp4(r: Random, size: Int): ByteArray = file(r, size, ByteOrder.BIG_ENDIAN, 32) {
        putInt(24).ascii("ftyp").ascii("isom").putInt(0x200).ascii("isom").ascii("mp41").putInt(size - 24).ascii("mdat")
    }

    private fun tflite(r: Random, size: Int): ByteArray = file(r, size, ByteOrder.LITTLE_ENDIAN, 8) { putInt(28).ascii("TFL3") }

    private fun file(r: Random, size: Int, order: ByteOrder, header: Int, write: ByteBuffer.() -> ByteBuffer): ByteArray {
        val b = ByteBuffer.allocate(size).order(order)
        b.write()
        check(b.position() == header)
        while (b.hasRemaining()) {
            val block = ByteArray(3 * KIB).also(r::nextBytes)
            repeat(10) { b.put(block, 0, minOf(block.size, b.remaining())) }
        }
        return b.array()
    }

    private fun ByteBuffer.ascii(s: String): ByteBuffer = put(s.toByteArray(Charsets.US_ASCII))

    private companion object {
        const val KIB = 1024
    }
}

val mediaAssets = tasks.register<MediaAssets>("mediaAssets")
androidComponents { onVariants { v -> v.sources.assets?.addGeneratedSourceDirectory(mediaAssets, MediaAssets::out) } }
