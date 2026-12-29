package dev.cbomatic.analyzers.macho

import java.util.BitSet

/** Reads what the dynamic linker is told to bind: from opcodes, or from chained fixups. */
internal class ImportReader(
    private val data: SliceBytes,
    private val load: LoadCommands,
    private val steps: Steps,
    private val problems: Problems,
) {
    val imports = ArrayList<MachoImport>()
    var complete = true
        private set
    val isChained: Boolean = load.chainedFixups != null

    private val slots = ArrayList<MachoSlot>()

    /**
     * Each text once. Comparing two long names takes time, so a name is looked up here only once each time its bytes are
     * read and paid for; after that its number stands for it.
     */
    private val names = HashMap<String, Name>()

    /** By the number of the name, the ordinal and the weak flag. */
    private val known = HashMap<Long, MachoImport>()

    /** While the weak table is read: the addresses of the slots that the other two fill, sorted. */
    private var taken: LongArray? = null

    /** Places on a chain, by their offset in the slice divided by four. */
    private val fixups = BitSet()

    /** The pointer format of the chains in a segment, by its address. */
    private val formats = HashMap<Long, Int>()
    private val base = load.base

    /** What each entry of the table of chained imports adds to the address of its symbol. */
    private var importAddends = LongArray(0)

    fun read() {
        val chained = load.chainedFixups
        val opcodes = load.dyldInfo
        if (chained != null) {
            // The dynamic linker takes these first, too.
            if (opcodes != null) incomplete(MachoProblem.DUPLICATE_COMMAND)
            attempt { chained(chained) }
        } else if (opcodes != null) {
            attempt { bind(opcodes.bind, Table.BIND) }
            attempt { bind(opcodes.lazyBind, Table.LAZY) }
            if (opcodes.weakBind.size > 0) {
                taken = LongArray(slots.size) { slots[it].address }.also { it.sort() }
                attempt { bind(opcodes.weakBind, Table.WEAK) }
                taken = null
            }
        } else {
            incomplete(MachoProblem.NO_BIND_DATA)
        }
    }

    /** One slot for each address, by address. */
    fun sortedSlots(): List<MachoSlot> {
        val out = ArrayList<MachoSlot>(slots.size)
        for (slot in slots.sortedBy { it.address }) {
            val last = out.lastOrNull()
            if (last == null || last.address != slot.address) {
                out += slot
            } else if (last.import !== slot.import || last.addend != slot.addend) {
                // By identity: there is one object for each import, and names can be long.
                incomplete(MachoProblem.SLOT_CONFLICT)
                out[out.size - 1] = slot
            }
        }
        return out
    }

    private fun incomplete(problem: MachoProblem) {
        problems.add(problem)
        complete = false
    }

    private inline fun attempt(part: () -> Unit) {
        if (!problems.attempt(part)) complete = false
    }

    private class Name(val text: String, val id: Int)

    private fun named(text: String): Name = names.getOrPut(text) { Name(text, names.size) }

    private fun import(name: Name, ordinal: Int, weak: Boolean): MachoImport {
        val key = name.id.toLong() shl 33 or (ordinal.toLong() and 0xffffffffL shl 1) or (if (weak) 1L else 0L)
        known[key]?.let { return it }
        steps.spend(Steps.IMPORT)
        if (ordinal !in MachoImport.WEAK_LOOKUP..load.dylibs.size) incomplete(MachoProblem.BAD_ORDINAL)
        val library = if (ordinal in 1..load.dylibs.size) load.dylibs[ordinal - 1].name else null
        return MachoImport(name.text, ordinal, library, weak).also { known[key] = it; imports += it }
    }

    private fun slot(address: Long, import: MachoImport, addend: Long) {
        steps.spend(Steps.KEPT)
        slots += MachoSlot(address, import, addend)
    }

    // Opcodes

    /**
     * The weak table has the symbols that the dynamic linker looks up in all libraries, such as `operator new` of C++. It
     * names no library, and most of its slots are in another table too: that one says more, so it wins.
     */
    private enum class Table { BIND, LAZY, WEAK }

    private class BindState(var ordinal: Int?) {
        /** The name as it was read, and once a slot needs it, its entry in [names]. */
        var text: String? = null
        var name: Name? = null
        var weak = false
        var addend = 0L
        var segment: MachoSegment? = null
        var offset = 0L
        var import: MachoImport? = null
    }

    private fun bind(stream: LinkData, table: Table) {
        if (stream.size == 0L) return
        if (!data.allows(stream.offset, stream.size)) throw MachoStop(MachoProblem.BAD_BIND)
        val start = stream.offset.toInt()
        val cursor = Cursor(data, start, start + stream.size.toInt(), steps, MachoProblem.BAD_BIND)
        var state = BindState(if (table == Table.WEAK) MachoImport.WEAK_LOOKUP else null)
        while (cursor.more) {
            val byte = cursor.byte()
            val value = byte and 0xf
            if (table == Table.WEAK && byte in 0x10..0x3f) throw MachoStop(MachoProblem.BAD_BIND)
            when (byte and 0xf0) {
                // Each lazy entry stands alone, and zeros fill up the end.
                0x00 -> if (table == Table.LAZY) state = BindState(null) else return
                0x10 -> state.library(value)
                0x20 -> state.library(cursor.uleb().let { if (it in 0..Int.MAX_VALUE) it.toInt() else throw MachoStop(MachoProblem.BAD_ORDINAL) })
                0x30 -> state.library(if (value == 0) 0 else value - 16)
                0x40 -> {
                    state.text = cursor.text(MachoReader.MAX_NAME).ifEmpty { throw MachoStop(MachoProblem.BAD_NAME) }
                    state.name = null
                    state.weak = value and 1 != 0
                    state.import = null
                }
                0x50 -> if (value != POINTER) throw MachoStop(MachoProblem.BAD_BIND)
                0x60 -> state.addend = cursor.sleb()
                0x70 -> {
                    state.segment = load.segments.getOrNull(value)
                    state.offset = cursor.uleb()
                }
                // A step back is a very large number: the sum is meant to wrap around.
                0x80 -> state.offset += cursor.uleb()
                0x90 -> bound(state, POINTER_SIZE)
                0xa0 -> bound(state, POINTER_SIZE) { cursor.uleb() }
                0xb0 -> bound(state, POINTER_SIZE + value * POINTER_SIZE)
                0xc0 -> {
                    val count = cursor.uleb()
                    val step = cursor.uleb() + POINTER_SIZE
                    // As an unsigned number; the budget or the end of the segment ends a huge one.
                    var i = 0L
                    while (i != count) {
                        steps.spend(1)
                        bound(state, step)
                        i++
                    }
                }
                0xd0 -> throw MachoStop(MachoProblem.THREADED_BIND)
                else -> throw MachoStop(MachoProblem.BAD_BIND)
            }
        }
    }

    private fun BindState.library(number: Int) {
        ordinal = number
        import = null
    }

    private inline fun bound(state: BindState, step: Long, more: () -> Long = { 0 }) {
        val segment = state.segment
        val text = state.text
        val ordinal = state.ordinal
        val inside = segment != null && segment.mapped && state.offset >= 0 && state.offset <= segment.size - POINTER_SIZE
        if (segment == null || !inside || text == null || ordinal == null) throw MachoStop(MachoProblem.BAD_BIND)
        val address = segment.address + state.offset
        val taken = taken
        // A search among millions of slots is no single step.
        if (taken != null) steps.spend(Steps.KEPT)
        if (taken == null || taken.binarySearch(address) < 0) {
            val name = state.name ?: named(text).also { state.name = it }
            val import = state.import ?: import(name, ordinal, state.weak).also { state.import = it }
            slot(address, import, state.addend)
        }
        state.offset += step + more()
    }

    // Chained fixups

    private fun chained(link: LinkData) {
        if (!data.allows(link.offset, link.size) || link.size < CHAINED_HEADER) throw MachoStop(MachoProblem.BAD_FIXUPS)
        val start = link.offset.toInt()
        if (data.s32(start) != 0) throw MachoStop(MachoProblem.BAD_FIXUPS)
        var table: Array<MachoImport?>? = null
        attempt { table = importTable(start, link.size) }
        attempt { starts(start, link.size, table) }
    }

    private fun importTable(start: Int, size: Long): Array<MachoImport?> {
        val at = data.u32(start + 8)
        val pool = data.u32(start + 12)
        val count = data.u32(start + 16)
        val format = data.s32(start + 20)
        val entry = when (format) {
            1 -> 4
            2 -> 8
            3 -> 16
            else -> throw MachoStop(MachoProblem.IMPORT_FORMAT)
        }
        if (data.s32(start + 24) != 0) throw MachoStop(MachoProblem.COMPRESSED_NAMES)
        if (at > size || count > (size - at) / entry || pool > size) throw MachoStop(MachoProblem.BAD_FIXUPS)
        importAddends = LongArray(if (format == 1) 0 else count.toInt())
        val table = arrayOfNulls<MachoImport>(count.toInt())
        // Many entries may use one name: its bytes are read once.
        val texts = HashMap<Long, Name?>()
        for (i in table.indices) {
            steps.spend(1)
            val entryAt = start + at.toInt() + i * entry
            val ordinal: Int
            val weak: Boolean
            val name: Long
            if (format == 3) {
                val word = data.s64(entryAt)
                ordinal = (word and 0xffff).toInt().let { if (it > 0xfff0) it - 0x10000 else it }
                weak = word ushr 16 and 1 != 0L
                name = word ushr 32
                importAddends[i] = data.s64(entryAt + 8)
            } else {
                val word = data.s32(entryAt)
                ordinal = (word and 0xff).let { if (it > 0xf0) it - 0x100 else it }
                weak = word ushr 8 and 1 != 0
                name = (word ushr 9).toLong()
                if (format == 2) importAddends[i] = data.s32(entryAt + 4).toLong()
            }
            attempt {
                if (name !in texts) {
                    steps.spend(Steps.NAME)
                    texts[name] = name(start + pool + name, start + size)?.let(::named)
                }
                table[i] = import(texts[name] ?: throw MachoStop(MachoProblem.BAD_NAME), ordinal, weak)
            }
        }
        return table
    }

    /** The name at [at], or null if it is not a name; both are kept, so no byte is read for each user of it. */
    private fun name(at: Long, end: Long): String? {
        if (at >= end) return null
        val limit = minOf(end, at + MachoReader.MAX_NAME + 1).toInt()
        val stop = data.textEnd(at.toInt(), limit)
        steps.spend(if (stop == null) limit - at else stop - at + 1)
        return stop?.let { data.text(at.toInt(), it) }?.ifEmpty { null }
    }

    private fun starts(start: Int, size: Long, table: Array<MachoImport?>?) {
        val at = data.u32(start + 4)
        if (at > size - 4) throw MachoStop(MachoProblem.BAD_FIXUPS)
        val count = data.u32(start + at.toInt())
        if (count > load.segments.size || count > (size - at - 4) / 4) throw MachoStop(MachoProblem.BAD_FIXUPS)
        for (i in 0 until count.toInt()) {
            steps.spend(1)
            val info = data.u32(start + at.toInt() + 4 + i * 4)
            if (info != 0L) attempt { segmentStarts(start, at + info, size, i, table) }
        }
    }

    private fun segmentStarts(start: Int, info: Long, size: Long, index: Int, table: Array<MachoImport?>?) {
        if (info > size - SEGMENT_STARTS) throw MachoStop(MachoProblem.BAD_FIXUPS)
        val at = start + info.toInt()
        val segment = load.segments[index]
        val pageSize = data.u16(at + 4)
        val format = data.u16(at + 6)
        val pages = data.u16(at + 20)
        if (format != ADDRESSES && format != OFFSETS) throw MachoStop(MachoProblem.POINTER_FORMAT)
        val sound = segment.mapped && base != null && data.s64(at + 8) == segment.address - base &&
            (pageSize == 0x1000 || pageSize == 0x4000) && segment.fileOffset % STRIDE == 0L && pages * 2 <= size - info - SEGMENT_STARTS
        if (!sound) throw MachoStop(MachoProblem.BAD_FIXUPS)
        formats[segment.address] = format
        for (page in 0 until pages) {
            steps.spend(1)
            val first = data.u16(at + SEGMENT_STARTS + page * 2)
            if (first == NO_CHAIN) continue
            attempt {
                if (first and MULTI_START != 0) throw MachoStop(MachoProblem.MULTI_START_PAGE)
                chain(segment, page.toLong() * pageSize, first, pageSize, table)
            }
        }
    }

    private fun chain(segment: MachoSegment, page: Long, first: Int, pageSize: Int, table: Array<MachoImport?>?) {
        var offset = first
        while (true) {
            steps.spend(1)
            val inside = offset % STRIDE == 0 && offset <= pageSize - POINTER_SIZE && page + offset <= segment.fileSize - POINTER_SIZE
            val at = segment.fileOffset + page + offset
            if (!inside || !data.allows(at, POINTER_SIZE)) throw MachoStop(MachoProblem.BAD_CHAIN)
            fixups.set((at / STRIDE).toInt())
            val word = data.s64(at.toInt())
            if (word < 0 && table != null) {
                val ordinal = (word and 0xffffff).toInt()
                if (ordinal >= table.size) throw MachoStop(MachoProblem.BAD_CHAIN)
                // A null has its own reason already.
                table[ordinal]?.let { slot(segment.address + page + offset, it, (word ushr 24 and 0xff) + (importAddends.getOrNull(ordinal) ?: 0)) }
            }
            val next = (word ushr 51 and 0xfff).toInt()
            if (next == 0) return
            offset += next * STRIDE
        }
    }

    /** The address that the chained pointer at [at] in the slice holds, or null if no chain goes through it or it is bound. */
    fun chainedTarget(segment: MachoSegment, at: Int): Long? {
        if (at % STRIDE != 0 || !fixups[at / STRIDE]) return null
        val word = data.s64(at)
        if (word < 0) return null
        val target = word and 0xfffffffffL
        return if (formats[segment.address] == OFFSETS) base?.plus(target) else target
    }

    private companion object {
        /** `BIND_TYPE_POINTER`; the other two are for code that is changed at load time. */
        const val POINTER = 1
        const val POINTER_SIZE = 8L
        const val CHAINED_HEADER = 28
        const val SEGMENT_STARTS = 22
        const val NO_CHAIN = 0xffff
        const val MULTI_START = 0x8000

        /** `DYLD_CHAINED_PTR_64` and `DYLD_CHAINED_PTR_64_OFFSET`. */
        const val ADDRESSES = 2
        const val OFFSETS = 6
        const val STRIDE = 4
    }
}

/** Looks up slots by address. */
internal class SlotTable(private val slots: List<MachoSlot>) {
    private val addresses = LongArray(slots.size) { slots[it].address }

    fun at(address: Long): MachoSlot? = addresses.binarySearch(address).let { if (it >= 0) slots[it] else null }
}

/** Bounded access by address, for what is read after the imports. */
internal class MachoMemory(
    private val data: SliceBytes,
    private val load: LoadCommands,
    private val imports: ImportReader,
    private val slots: SlotTable,
    private val importsComplete: Boolean,
) {
    private fun offset(address: Long, size: Long): Int? {
        val segment = load.segmentAt(address, size) ?: return null
        return load.offsetOf(segment, address).takeIf { data.allows(it, size) }?.toInt()
    }

    fun bytes(address: Long, size: Int): ByteArray? = offset(address, size.toLong())?.let { data.copy(it, size) }

    fun cString(address: Long, maxBytes: Int): String? {
        val start = offset(address, 1) ?: return null
        val segment = load.segmentAt(address, 1) ?: return null
        val inFile = minOf(segment.fileOffset + segment.fileSize, start + maxBytes.toLong())
        // Up to the encrypted bytes, if they come after the start.
        val end = data.encrypted?.takeIf { it.start > start }?.let { minOf(inFile, it.start) } ?: inFile
        return data.textEnd(start, end.toInt())?.let { data.text(start, it) }
    }

    fun pointer(address: Long): MachoPointer? {
        slots.at(address)?.let { return MachoPointer.Import(it) }
        val at = offset(address, 8) ?: return null
        val segment = load.segmentAt(address, 8) ?: return null
        val target = when {
            imports.isChained -> imports.chainedTarget(segment, at)
            // A slot that was not read holds the address of a helper, which is not where it leads.
            importsComplete -> data.s64(at)
            else -> null
        }
        return target?.takeIf { it != 0L && load.isMapped(it) }?.let { MachoPointer.Address(it) }
    }
}
