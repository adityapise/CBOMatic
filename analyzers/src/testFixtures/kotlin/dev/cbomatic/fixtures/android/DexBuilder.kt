package dev.cbomatic.fixtures.android

import com.android.tools.smali.smali.Smali
import com.android.tools.smali.smali.SmaliOptions
import java.nio.file.Files
import java.util.zip.Adler32

/** DEX files from smali source (A.18), assembled at test time with the `smali` test dependency. */
object DexBuilder {
    /** Assembles [classes] (one smali class each) into one DEX for [apiLevel]. */
    fun dex(vararg classes: String, apiLevel: Int = 28): ByteArray {
        val dir = Files.createTempDirectory("dexbuilder")
        try {
            val files = classes.mapIndexed { i, src -> dir.resolve("c$i.smali").also { Files.writeString(it, src.trimIndent() + "\n") }.toString() }
            val out = dir.resolve("classes.dex")
            val options = SmaliOptions().apply {
                this.apiLevel = apiLevel
                outputDexFile = out.toString()
                jobs = 1
            }
            check(Smali.assemble(options, files)) { "smali failed" }
            return Files.readAllBytes(out)
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    /** A class with one static method `m()V` whose body is [body] (smali instructions). */
    fun cls(name: String, body: String = "return-void", registers: Int = 4, superName: String = "Ljava/lang/Object;", interfaces: List<String> = emptyList()): String = """
        .class public $name
        .super $superName
        ${interfaces.joinToString("\n        ") { ".implements $it" }}
        .method public static m()V
            .registers $registers
            ${body.trimIndent().lines().joinToString("\n            ")}
        .end method
    """

    /**
     * A name smali accepts that stands for [text] until [withTexts] writes [text] over it. It is unique per [index] and
     * has the same number of characters and of bytes, so no length or offset in the DEX file changes. The first 4
     * characters of [text] must be ASCII.
     */
    fun placeholder(index: Int, text: String): String {
        require(index in 0..99 && text.length >= 4 && text.take(4).all { it.code in 1..0x7f }) { "no placeholder for text $index" }
        return "Q${index + 100}" + text.drop(4).map { c -> if (c.code in 1..0x7f) 'x' else if (c.code in 0x80..0x7ff) '\u00e9' else '\u4e2d' }.joinToString("")
    }

    /**
     * [dex] with the [placeholder] of every text of [texts] (index = position) replaced by the text: class names and
     * constants can then hold any character (T09). The string table is no longer sorted; the parser does not need that.
     */
    fun withTexts(dex: ByteArray, texts: List<String>): ByteArray {
        fun raw(t: String) = String(t.toByteArray(Charsets.UTF_8), Charsets.ISO_8859_1)
        val patched = texts.foldIndexed(String(dex, Charsets.ISO_8859_1)) { i, s, t ->
            val from = raw(placeholder(i, t))
            check(from in s) { "placeholder $i is not in the DEX file" }
            s.replace(from, raw(t))
        }
        return patched.toByteArray(Charsets.ISO_8859_1).also {
            check(it.size == dex.size) { "a placeholder has another length than its text" }
            fixChecksum(it)
        }
    }

    /** Sets the 3 version digits ("039" → "041") and fixes the Adler-32 checksum (the SHA-1 signature is left as is). */
    fun withVersion(dex: ByteArray, version: String): ByteArray {
        val b = dex.copyOf()
        version.forEachIndexed { i, c -> b[4 + i] = c.code.toByte() }
        fixChecksum(b)
        return b
    }

    /**
     * [dex] as a 041 container whose `container_size` claims [extra] bytes behind the end of the file, so the next
     * section's header would lie outside it (A.18 hostile set).
     */
    fun containerPastEnd(dex: ByteArray, extra: Long = 4096): ByteArray {
        val b = withVersion(dex, "041")
        putU32(b, 0x24, 0x78) // header_size of a container section
        putU32(b, 0x70, b.size + extra) // container_size
        putU32(b, 0x74, 0) // header_offset
        fixChecksum(b)
        return b
    }

    fun fixChecksum(b: ByteArray) {
        val adler = Adler32().apply { update(b, 12, b.size - 12) }.value
        for (i in 0 until 4) b[8 + i] = ((adler ushr (8 * i)) and 0xff).toByte()
    }

    fun putU32(b: ByteArray, offset: Int, v: Long) {
        for (i in 0 until 4) b[offset + i] = ((v ushr (8 * i)) and 0xff).toByte()
    }

    fun u32(b: ByteArray, offset: Int): Long = (0 until 4).sumOf { ((b[offset + it].toLong() and 0xff) shl (8 * it)) }
}
