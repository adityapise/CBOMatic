package dev.cbomatic.analyzers.hermes

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** A Hermes file with only what [HbcFile] reads: headers, strings, bodies and large headers. */
internal class HbcImage(private val version: Int) {
    class Str(val text: String, val utf16: Boolean = false, val overflow: Boolean = false)

    /**
     * [at] puts the body at that many bytes from the first body instead of behind the previous one. Without [code] the
     * body is zeros, which are `Unreachable`. [tables] lie behind the body, aligned to 4, as switch tables do.
     * [handlers] (start, end, target) set the flag and give an exception table; it follows the large header, if there is one.
     * [count] overrides the number of handlers the table claims.
     */
    class Fn(
        val size: Int = 4,
        val parameters: Int = 1,
        val name: Int = 0,
        val large: Boolean = false,
        val at: Int? = null,
        val code: ByteArray? = null,
        val tables: ByteArray = ByteArray(0),
        val handlers: List<Triple<Int, Int, Int>>? = null,
        val count: Int? = null,
        val registers: Int = 1,
    ) {
        val length: Int get() = code?.size ?: size
    }

    var strings = listOf(Str("global"), Str("\u0915\ud800", utf16 = true), Str("long one", overflow = true))
    var functions = listOf(Fn(), Fn(size = 8, parameters = 2, name = 1, large = true))

    /** The literal buffers; [objectValues] is written for 96, [shapes] (key offset, count) for 98 and 99. */
    var values = ByteArray(0)
    var keys = ByteArray(0)
    var objectValues = ByteArray(0)
    var shapes = emptyList<Pair<Int, Int>>()

    /** The largest file [build] can make. */
    var capacity = 1 shl 16

    var functionHeaders = 0
    var smallStrings = 0
    var overflowStrings = 0
    var bodies = 0
    var exceptionTables = mutableListOf<Int>()
    var bigints = 0
    var largeHeaders = mutableListOf<Int>()

    fun build(): ByteArray {
        val old = version == 96
        val out = ByteBuffer.allocate(capacity).order(ByteOrder.LITTLE_ENDIAN)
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

        var next4 = out.position()
        fun buffer(header: Int, bytes: ByteArray, count: Int = bytes.size) {
            next4 = align(next4)
            out.position(next4)
            out.put(bytes)
            out.putInt(header, count)
            next4 += bytes.size
        }
        buffer(80, values)
        buffer(84, keys)
        if (old) {
            buffer(88, objectValues)
        } else {
            val table = ByteBuffer.allocate(8 * shapes.size).order(ByteOrder.LITTLE_ENDIAN)
            shapes.forEach { (offset, count) -> table.putInt(offset).putInt(count) }
            buffer(88, table.array(), shapes.size)
        }

        val bigintTable = align(next4)
        bodies = align(bigintTable + 8 * bigints)
        var next = bodies
        val offsets = functions.map { f ->
            (f.at?.let { bodies + it } ?: next).also {
                val end = if (f.tables.isEmpty()) it + f.length else align(it + f.length) + f.tables.size
                next = maxOf(next, end)
                f.code?.forEachIndexed { i, b -> out.put(it + i, b) }
                f.tables.forEachIndexed { i, b -> out.put(align(it + f.length) + i, b) }
            }
        }
        var at = align(next)
        largeHeaders = mutableListOf()
        exceptionTables = mutableListOf()
        fun exceptionTable(f: Fn, from: Int): Int {
            val handlers = f.handlers!!
            exceptionTables += from
            out.putInt(from, f.count ?: handlers.size)
            handlers.forEachIndexed { i, (start, end, target) ->
                out.putInt(from + 4 + 12 * i, start).putInt(from + 8 + 12 * i, end).putInt(from + 12 + 12 * i, target)
            }
            return align(from + 4 + 12 * handlers.size)
        }
        functions.forEachIndexed { i, f ->
            val small = functionHeaders + smallSize * i
            val offset = offsets[i]
            if (f.large) {
                largeHeaders += at
                out.putInt(at, offset).putInt(at + 4, f.parameters)
                out.putInt(at + if (old) 8 else 12, f.length).putInt(at + if (old) 12 else 16, f.name)
                out.putInt(at + if (old) 20 else 28, f.registers)
                if (old) {
                    out.putInt(small, at and 0xffff).putInt(small + 8, at ushr 16)
                } else {
                    out.putInt(small, at and 0xffffff).putInt(small + 4, (at ushr 24) shl 14)
                }
                out.put(small + smallSize - 1, 0x20)
                val header = at
                at = align(at + largeSize(version))
                if (f.handlers != null) {
                    out.put(header + largeSize(version) - 1, 0x08)
                    // As the compiler does: the field leads to the header, and the table is behind it.
                    if (old) out.putInt(header + 16, header)
                    at = exceptionTable(f, at)
                }
            } else {
                out.putInt(small, offset or (f.parameters shl 25))
                out.putInt(small + 4, f.length or (f.name shl if (old) 15 else 14))
                if (old) out.putInt(small + 8, f.registers shl 25) else out.put(small + 8, f.registers.toByte())
                if (f.handlers != null) {
                    out.put(small + smallSize - 1, 0x08)
                    if (old) {
                        out.putInt(small + 8, at or (f.registers shl 25))
                        at = exceptionTable(f, at)
                    }
                }
            }
        }
        val debug = at
        val length = debug + 16 + 20
        out.putInt(64, bigints)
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
