package dev.cbomatic.analyzers.manifest

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Hand-made XML files and resource tables that cost far more than their bytes (C22, C23). */
object ResourceBombs {
    private fun le(size: Int, fill: ByteBuffer.() -> Unit): ByteArray = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN).apply(fill).array()

    private fun ByteBuffer.chunk(type: Int, headerSize: Int, size: Int) = putShort(type.toShort()).putShort(headerSize.toShort()).putInt(size)

    /** A string pool: [data] behind the [offsets]. */
    private fun pool(offsets: IntArray, data: ByteArray, utf8: Boolean): ByteArray {
        val size = 28 + 4 * offsets.size + (data.size + 3) / 4 * 4
        return le(size) {
            chunk(1, 28, size).putInt(offsets.size).putInt(0).putInt(if (utf8) 0x100 else 0).putInt(28 + 4 * offsets.size).putInt(0)
            offsets.forEach { putInt(it) }
            put(data)
        }
    }

    /** [n] equal strings, each stored on its own (UTF-16 "a"). */
    fun storedPool(n: Int): ByteArray = pool(IntArray(n) { 6 * it }, le(6 * n) { repeat(n) { putShort(1).putShort(97).putShort(0) } }, utf8 = false)

    /** [n] offsets of -1: no data, and ARSCLib gives the empty text for each. */
    fun absentPool(n: Int): ByteArray = pool(IntArray(n) { -1 }, ByteArray(0), utf8 = false)

    /** [n] different byte strings that are not UTF-8 and all decode to the same text. */
    fun invalidUtf8Pool(n: Int): ByteArray = pool(
        IntArray(n) { 8 * it },
        le(8 * n) {
            repeat(n) { i ->
                put(5).put(5)
                repeat(5) { d -> put((0xf8 + (i shr 3 * d and 7)).toByte()) }
                put(0)
            }
        },
        utf8 = true,
    )

    /** An XML file of [chunks]. */
    fun xml(vararg chunks: ByteArray): ByteArray {
        val size = 8 + chunks.sumOf { it.size }
        return le(size) {
            chunk(3, 8, size)
            chunks.forEach { put(it) }
        }
    }

    fun start(): ByteArray = le(36) {
        chunk(0x102, 16, 36).putInt(1).putInt(-1).putInt(-1).putInt(-1)
        putShort(20).putShort(20).putShort(0).putShort(0).putInt(0)
    }

    fun end(): ByteArray = le(24) { chunk(0x103, 16, 24).putInt(1).putInt(-1).putInt(-1).putInt(-1) }

    /** An XML file with [depth] elements one inside another. */
    fun nestedElements(depth: Int): ByteArray = xml(pool(IntArray(0), ByteArray(0), utf8 = false), *Array(depth) { start() }, *Array(depth) { end() })

    /** A table with two value pools: ARSCLib never gets past the second. With [behind] it follows the table chunk. */
    fun twoPools(behind: Boolean = false): ByteArray {
        val pool = storedPool(1)
        val table = 12 + (if (behind) 1 else 2) * pool.size
        return le(12 + 2 * pool.size) {
            chunk(2, 12, table).putInt(0)
            put(pool)
            put(pool)
        }
    }

    /** Four bytes that read as the first half of a string pool header, and a chunk of type 0x7777 behind the table. */
    private fun ByteBuffer.spare() = putShort(1).putShort(28)

    /**
     * A table chunk with one pool and 4 spare bytes: ARSCLib reads on from them, past the size of the table, and finds a
     * second pool.
     */
    fun loopBehindTable(): ByteArray {
        val pool = storedPool(1)
        val table = 12 + pool.size + 4
        return le(table + 8) {
            chunk(2, 12, table).putInt(0)
            put(pool)
            spare()
            chunk(0x7777, 8, 8)
        }
    }

    /**
     * A table chunk without a pool and 4 spare bytes: the pool ARSCLib finds behind them has [n] equal strings. Behind
     * the spare bytes, the type and header size of the next chunk are the pool's size and its size is the string count.
     * Its header size is its size, so it has no content.
     */
    fun stringsBehindTable(n: Int): ByteArray {
        // The pool's offsets run on behind that chunk: 8-byte chunks there, which read as the offsets 524,288 and 8.
        val small = (3 * n + 24) / 8 + 1
        // Then empty data up to the higher of the two offsets.
        val big = 65_532
        val bigs = 9
        return le(16 + n + 8 * small + bigs * big) {
            chunk(2, 12, 16).putInt(0)
            spare()
            chunk(0x7777, n, n)
            putInt(0).putInt(0).putInt(28 + 4 * n)
            position(16 + n)
            repeat(small) { chunk(0, 8, 8) }
            repeat(bigs) {
                val at = position()
                chunk(0, big, big)
                position(at + big)
            }
        }
    }

    /** A table with [types] sparse type chunks of one entry each, at index 65 535, or with [oneHigh] only the first one there. */
    fun sparseTable(types: Int, oneHigh: Boolean = false): ByteArray {
        val names = storedPool(1)
        val type = 36 + 4 + 16
        val pack = 288 + 2 * names.size + types * type
        return le(12 + pack) {
            chunk(2, 12, 12 + pack).putInt(1)
            chunk(0x200, 288, pack).putInt(0x7f)
            position(12 + 288)
            put(names)
            put(names)
            repeat(types) { t ->
                val at = position()
                chunk(0x201, 36, type).put(1).put(1).putShort(0).putInt(1).putInt(36 + 4).putInt(16).putShort((t + 1).toShort())
                position(at + 36)
                putShort((if (oneHigh && t > 0) 0 else 0xffff).toShort()).putShort(0)
                putShort(8).putShort(0).putInt(0).putShort(8).put(0).put(0x10).putInt(1)
            }
        }
    }

    /**
     * A table with [types] type chunks of [slots] 32-bit offsets each. All offsets share one entry, or with [empty] no
     * slot has an entry.
     */
    fun table(types: Int, slots: Int, empty: Boolean = false): ByteArray {
        val names = storedPool(1)
        val type = 36 + 4 * slots + 16
        val pack = 288 + 2 * names.size + types * type
        return le(12 + pack) {
            chunk(2, 12, 12 + pack).putInt(1)
            chunk(0x200, 288, pack).putInt(0x7f)
            position(12 + 288)
            put(names)
            put(names)
            repeat(types) { t ->
                val at = position()
                chunk(0x201, 36, type).put(1).put(0).putShort(0).putInt(slots).putInt(36 + 4 * slots).putInt(16).putShort((t + 1).toShort())
                position(at + 36)
                repeat(slots) { putInt(if (empty) -1 else 0) }
                putShort(8).putShort(0).putInt(0).putShort(8).put(0).put(0x10).putInt(1)
            }
        }
    }
}
