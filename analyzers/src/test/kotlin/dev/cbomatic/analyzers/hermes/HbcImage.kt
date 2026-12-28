package dev.cbomatic.analyzers.hermes

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** A Hermes file with only what [HbcFile] reads: headers, strings, bodies and large headers. */
internal class HbcImage(private val version: Int) {
    class Str(val text: String, val utf16: Boolean = false, val overflow: Boolean = false)

    /** [at] puts the body at that many bytes from the first body instead of behind the previous one. */
    class Fn(val size: Int = 4, val parameters: Int = 1, val name: Int = 0, val large: Boolean = false, val at: Int? = null)

    var strings = listOf(Str("global"), Str("\u0915\ud800", utf16 = true), Str("long one", overflow = true))
    var functions = listOf(Fn(), Fn(size = 8, parameters = 2, name = 1, large = true))

    var functionHeaders = 0
    var smallStrings = 0
    var overflowStrings = 0
    var bodies = 0
    var largeHeaders = mutableListOf<Int>()

    fun build(): ByteArray {
        val old = version == 96
        val out = ByteBuffer.allocate(1 shl 16).order(ByteOrder.LITTLE_ENDIAN)
        out.putLong(0, 0x1F1903C103BC1FC6L).putInt(8, version)
        val smallSize = if (old) 16 else 12
        val storage = java.io.ByteArrayOutputStream()
        val entries = mutableListOf<Int>()
        val overflow = mutableListOf<Pair<Int, Int>>()
        for (s in strings) {
            val offset = storage.size()
            storage.write(s.text.toByteArray(if (s.utf16) Charsets.UTF_16LE else Charsets.ISO_8859_1).let { bytes ->
                // The Java encoder replaces unpaired surrogates, so UTF-16 is written by hand.
                if (s.utf16) ByteArray(2 * s.text.length) { (s.text[it / 2].code shr (8 * (it % 2))).toByte() } else bytes
            })
            val utf16 = if (s.utf16) 1 else 0
            entries += if (s.overflow) {
                overflow += offset to s.text.length
                utf16 or (overflow.size - 1 shl 1) or (255 shl 24)
            } else {
                utf16 or (offset shl 1) or (s.text.length shl 24)
            }
        }
        functionHeaders = 128
        smallStrings = functionHeaders + smallSize * functions.size
        overflowStrings = smallStrings + 4 * entries.size
        val storageAt = overflowStrings + 8 * overflow.size
        entries.forEachIndexed { i, e -> out.putInt(smallStrings + 4 * i, e) }
        overflow.forEachIndexed { i, (o, l) -> out.putInt(overflowStrings + 8 * i, o).putInt(overflowStrings + 8 * i + 4, l) }
        out.position(storageAt)
        out.put(storage.toByteArray())

        bodies = align(out.position())
        var next = bodies
        val offsets = functions.map { f -> (f.at?.let { bodies + it } ?: next).also { next = maxOf(next, it + f.size) } }
        var at = align(next)
        largeHeaders = mutableListOf()
        functions.forEachIndexed { i, f ->
            val small = functionHeaders + smallSize * i
            val offset = offsets[i]
            if (f.large) {
                largeHeaders += at
                out.putInt(at, offset).putInt(at + 4, f.parameters)
                out.putInt(at + if (old) 8 else 12, f.size).putInt(at + if (old) 12 else 16, f.name)
                if (old) {
                    out.putInt(small, at and 0xffff).putInt(small + 8, at ushr 16)
                } else {
                    out.putInt(small, at and 0xffffff).putInt(small + 4, (at ushr 24) shl 14)
                }
                out.put(small + smallSize - 1, 0x20)
                at = align(at + largeSize(version))
            } else {
                out.putInt(small, offset or (f.parameters shl 25))
                out.putInt(small + 4, f.size or (f.name shl if (old) 15 else 14))
            }
        }
        val debug = at
        val length = debug + 16 + 20
        out.putInt(32, length).putInt(40, functions.size).putInt(52, strings.size).putInt(56, overflow.size)
        out.putInt(60, storage.size()).putInt(if (old) 104 else 108, debug)
        return out.array().copyOf(length)
    }

    private fun align(n: Int) = (n + 3) and 3.inv()

    companion object {
        fun largeSize(version: Int): Int = when (version) {
            96 -> 31
            98 -> 37
            else -> 36
        }

        fun patch(bytes: ByteArray, at: Int, value: Int): ByteArray =
            bytes.copyOf().also { ByteBuffer.wrap(it).order(ByteOrder.LITTLE_ENDIAN).putInt(at, value) }
    }
}
