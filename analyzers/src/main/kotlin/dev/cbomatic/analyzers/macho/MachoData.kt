package dev.cbomatic.analyzers.macho

/** Ends the reading of one part of the file. */
internal class MachoStop(val problem: MachoProblem) : Exception(problem.name, null, false, false)

/** The one budget of a file. Once a charge does not fit, no later one does. */
internal class Steps(private val limit: Long) {
    var used = 0L
        private set
    private var over = false

    fun spend(count: Long) {
        if (over || count > limit - used) {
            over = true
            throw MachoStop(MachoProblem.BUDGET)
        }
        used += count
    }

    companion object {
        /** For each segment, section, library, slot, stub, use and data range that is kept: 30 to 400 bytes, a segment most. */
        const val KEPT = 16L

        /** For each import that is kept, with its name in two tables. */
        const val IMPORT = 128L

        /** For each function start that is kept: four bytes. */
        const val FUNCTION = 4L

        /** For each place of a name in the table of chained imports, also one that holds no name. */
        const val NAME = 32L
    }
}

/** What was read, what went wrong, and whether a part is whole. */
internal class Problems {
    private val found = sortedSetOf<MachoProblem>()

    fun add(problem: MachoProblem) {
        found += problem
    }

    fun toList(): List<MachoProblem> = found.toList()

    /** True if [part] got to its end. A used-up budget also ends the loop around it. */
    inline fun attempt(part: () -> Unit): Boolean = try {
        part()
        true
    } catch (e: MachoStop) {
        if (e.problem == MachoProblem.BUDGET) throw e
        add(e.problem)
        false
    }

    /** As [attempt], for a whole stage. */
    inline fun stage(part: () -> Unit): Boolean = try {
        part()
        true
    } catch (e: MachoStop) {
        add(e.problem)
        false
    }
}

/**
 * The bytes of one slice, little endian, by offset in the slice. The caller asks [allows] before it reads: that also
 * refuses the encrypted bytes.
 */
internal class SliceBytes(private val bytes: ByteArray, private val base: Int, val size: Int) {
    var encrypted: MachoRange? = null

    fun allows(at: Long, length: Long): Boolean {
        if (at < 0 || length < 0 || at > size || length > size - at) return false
        val hidden = encrypted ?: return true
        return length == 0L || at >= hidden.end || at + length <= hidden.start
    }

    fun u8(at: Int): Int = bytes[base + at].toInt() and 0xff

    fun u16(at: Int): Int = u8(at) or (u8(at + 1) shl 8)

    fun s32(at: Int): Int = u16(at) or (u16(at + 2) shl 16)

    fun u32(at: Int): Long = s32(at).toLong() and 0xffffffffL

    fun s64(at: Int): Long = u32(at) or (u32(at + 4) shl 32)

    fun copy(at: Int, length: Int): ByteArray = bytes.copyOfRange(base + at, base + at + length)

    /** The text at [at], which ends at the first zero before [end], or null without one. */
    fun textEnd(at: Int, end: Int): Int? = (at until end).firstOrNull { bytes[base + it] == 0.toByte() }

    fun text(at: Int, end: Int): String = String(bytes, base + at, end - at, Charsets.UTF_8)

    /** A name of [MachoSegment] or [MachoSection]: 16 bytes, filled up with zeros. */
    fun fixedName(at: Int): String = text(at, textEnd(at, at + NAME_SIZE) ?: (at + NAME_SIZE))

    private companion object {
        const val NAME_SIZE = 16
    }
}

/** Reads a stream of opcodes or numbers; past its [end] and for a number over 64 bits it stops with [problem]. */
internal class Cursor(
    private val data: SliceBytes,
    var at: Int,
    private val end: Int,
    private val steps: Steps,
    private val problem: MachoProblem,
) {
    val more: Boolean get() = at < end

    fun byte(): Int {
        if (at >= end) throw MachoStop(problem)
        steps.spend(1)
        return data.u8(at++)
    }

    fun uleb(): Long = number(signed = false)

    fun sleb(): Long = number(signed = true)

    private fun number(signed: Boolean): Long {
        var value = 0L
        var shift = 0
        while (true) {
            val byte = byte()
            val bits = (byte and 0x7f).toLong()
            // The tenth byte holds the last bit only; in a signed number the other six repeat it.
            val fits = shift < 63 || shift == 63 && (bits == 0L || bits == if (signed) 0x7fL else 1L)
            if (!fits) throw MachoStop(problem)
            value = value or (bits shl shift)
            shift += 7
            if (byte and 0x80 == 0) return if (signed && shift < 64 && bits and 0x40 != 0L) value or (-1L shl shift) else value
        }
    }

    fun text(limit: Int): String {
        val stop = data.textEnd(at, minOf(end.toLong(), at + limit + 1L).toInt()) ?: throw MachoStop(MachoProblem.BAD_NAME)
        steps.spend(stop - at + 1L)
        return data.text(at, stop).also { at = stop + 1 }
    }
}

/** Sorted, with overlapping or touching ranges joined. */
internal fun merge(ranges: List<MachoRange>): List<MachoRange> {
    val out = ArrayList<MachoRange>()
    for (range in ranges.sortedBy { it.start }) {
        val last = out.lastOrNull()
        when {
            range.end <= range.start -> Unit
            last != null && range.start <= last.end -> out[out.size - 1] = MachoRange(last.start, maxOf(last.end, range.end))
            else -> out += range
        }
    }
    return out
}
