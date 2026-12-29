package dev.cbomatic.analyzers.macho

/** Finds the stubs and the instructions that use a slot. Only the forms that linkers write are recognised. */
internal class CodeReader(
    private val data: SliceBytes,
    private val load: LoadCommands,
    private val slots: SlotTable,
    private val steps: Steps,
    private val problems: Problems,
) {
    private val base = load.base

    /** Function starts as distances from [base], ascending. */
    private var starts = IntArray(64)
    private var startCount = 0

    /** From this address on, function starts are not known. */
    private var startsEnd = Long.MAX_VALUE

    var dataInCode: List<MachoRange> = emptyList()
        private set

    private val stubs = ArrayList<MachoStub>()
    private val stubRanges = ArrayList<MachoRange>()
    private val uses = ArrayList<MachoUse>()
    private var unresolvedStubs = 0
    private var unresolvedCalls = 0
    private var readable = false
    private var complete = true

    fun functions(): List<Long> = Functions(base ?: 0, starts.copyOf(startCount))

    fun result(whole: Boolean): MachoCode? =
        if (readable) MachoCode(whole && complete && load.sectionsComplete, stubs, unresolvedStubs, uses, unresolvedCalls) else null

    fun readFunctions() {
        val link = load.functionStarts ?: return
        if (link.size == 0L) return
        startsEnd = 0
        if (base == null || !data.allows(link.offset, link.size)) throw MachoStop(MachoProblem.BAD_FUNCTION_STARTS)
        val cursor = Cursor(data, link.offset.toInt(), (link.offset + link.size).toInt(), steps, MachoProblem.BAD_FUNCTION_STARTS)
        var last = 0L
        while (cursor.more) {
            val delta = cursor.uleb()
            if (delta == 0L) break
            if (delta < 0 || delta % 4 != 0L || delta > Int.MAX_VALUE - last) throw MachoStop(MachoProblem.BAD_FUNCTION_STARTS)
            steps.spend(Steps.FUNCTION)
            last += delta
            if (startCount == starts.size) starts = starts.copyOf(startCount * 2)
            starts[startCount++] = last.toInt()
            // The last start before an error may have others after it that are not known.
            startsEnd = base + last
        }
        startsEnd = Long.MAX_VALUE
    }

    fun readDataInCode() {
        val link = load.dataInCode ?: return
        if (link.size == 0L) return
        if (base == null || !data.allows(link.offset, link.size)) throw MachoStop(MachoProblem.BAD_DATA_IN_CODE)
        val ranges = ArrayList<MachoRange>()
        try {
            for (i in 0 until (link.size / DATA_ENTRY).toInt()) {
                steps.spend(Steps.KEPT)
                val at = link.offset.toInt() + i * DATA_ENTRY
                val start = base + data.u32(at)
                ranges += MachoRange(start, start + data.u16(at + 4))
            }
        } finally {
            dataInCode = merge(ranges)
        }
        if (link.size % DATA_ENTRY != 0L) throw MachoStop(MachoProblem.BAD_DATA_IN_CODE)
    }

    fun readCode() {
        val all = load.segments.flatMap { it.sections }
        if (all.none { it.isCode }) throw MachoStop(MachoProblem.NO_CODE_SECTION)
        val sections = all.filter { (it.isCode || it.isStubs) && it.size > 0 }.sortedBy { it.address }
        if (sections.any(::isEncrypted)) return
        readable = true
        for (section in sections) if (section.isStubs) readStubs(section)
        val skipped = merge(dataInCode + stubRanges)
        var skip = 0
        var function = 0
        var done = 0L
        for (section in sections) {
            if (section.isStubs) continue
            val shift = fileShift(section) ?: continue
            var at = maxOf(section.address, alignUp(done))
            done = maxOf(done, section.end)
            // The register and the page of the instruction before, if that was an `adrp`.
            var register = -1
            var page = 0L
            while (at + 4 <= section.end) {
                while (skip < skipped.size && skipped[skip].end <= at) skip++
                if (skip < skipped.size && skipped[skip].start < at + 4) {
                    at = alignUp(skipped[skip].end)
                    register = -1
                    continue
                }
                steps.spend(1)
                val word = data.s32((at + shift).toInt())
                val branch = word and BRANCH_MASK
                val slot = when {
                    branch == BL || branch == B -> called(Arm64.branchTarget(at, word))
                    word and LDR_MASK == LDR && Arm64.base(word) == register -> slots.at(page + Arm64.scaledOffset(word))
                    word and LDR_LITERAL_MASK == LDR_LITERAL -> slots.at(Arm64.literalAddress(at, word))
                    else -> null
                }
                if (slot != null) {
                    steps.spend(Steps.KEPT)
                    while (function < startCount && starts[function] + (base ?: 0) <= at) function++
                    val start = if (function == 0 || at >= startsEnd) null else starts[function - 1] + (base ?: 0)
                    val kind = if (branch == BL) MachoUseKind.BL else if (branch == B) MachoUseKind.B else MachoUseKind.LOAD
                    uses += MachoUse(at, kind, slot, start?.takeIf { it >= section.address })
                }
                register = if (word and ADRP_MASK == ADRP) Arm64.target(word) else -1
                if (register >= 0) page = Arm64.pageAddress(at, word)
                at += 4
            }
        }
    }

    /** The slot behind the stub at [target]; a call into a stub section that reaches none is counted. */
    private fun called(target: Long): MachoSlot? {
        val range = stubRanges.binarySearch { if (it.end <= target) -1 else if (it.start > target) 1 else 0 }
        if (range < 0) return null
        val stub = stubs.binarySearchBy(target) { it.address }
        if (stub >= 0) return stubs[stub].slot
        unresolvedCalls++
        return null
    }

    private fun isEncrypted(section: MachoSection): Boolean {
        val segment = load.segmentAt(section.address, 1) ?: return false
        val start = load.offsetOf(segment, section.address)
        val length = minOf(section.size, segment.fileSize - (section.address - segment.address))
        return !data.allows(start, length)
    }

    /** What to add to an address in [section] to get its offset in the slice, or null if the section cannot be read. */
    private fun fileShift(section: MachoSection): Long? {
        val segment = load.segmentAt(section.address, section.size)
        if (segment != null && section.address % 4 == 0L) return segment.fileOffset - segment.address
        problems.add(MachoProblem.BAD_SECTION)
        complete = false
        return null
    }

    private fun readStubs(section: MachoSection) {
        val size = section.reserved2
        val last = stubRanges.lastOrNull()
        val shift = fileShift(section) ?: return
        if (last != null && section.address < last.end) {
            problems.add(MachoProblem.BAD_SECTION)
            complete = false
            return
        }
        stubRanges += MachoRange(section.address, section.end)
        if (size < STUB_SIZE || size % 4 != 0 || section.size % size != 0L) {
            problems.add(MachoProblem.BAD_STUBS)
            complete = false
            return
        }
        for (at in section.address until section.end step size.toLong()) {
            steps.spend(1)
            val slot = Arm64.stubPointer(at, data, (at + shift).toInt())?.let(slots::at)?.takeIf { it.addend == 0L }
            if (slot == null) {
                unresolvedStubs++
            } else {
                steps.spend(Steps.KEPT)
                stubs += MachoStub(at, slot)
            }
        }
    }

    private class Functions(private val base: Long, private val starts: IntArray) : AbstractList<Long>(), RandomAccess {
        override val size: Int get() = starts.size

        override fun get(index: Int): Long = base + starts[index]
    }

    private companion object {
        const val DATA_ENTRY = 8
        const val STUB_SIZE = 12
        const val BRANCH_MASK = 0xfc000000.toInt()
        const val BL = 0x94000000.toInt()
        const val B = 0x14000000
        const val LDR_MASK = 0xffc00000.toInt()
        const val LDR = 0xf9400000.toInt()
        const val LDR_LITERAL_MASK = 0xff000000.toInt()
        const val LDR_LITERAL = 0x58000000
        const val ADRP_MASK = 0x9f000000.toInt()
        const val ADRP = 0x90000000.toInt()
        const val BR_MASK = 0xfffffc1f.toInt()
        const val BR = 0xd61f0000.toInt()
        const val NOP = 0xd503201f.toInt()

        fun alignUp(address: Long): Long = address + 3 and -4L
    }

    /** The fields of the few instructions that are read. */
    private object Arm64 {
        fun target(word: Int): Int = word and 31

        fun base(word: Int): Int = word ushr 5 and 31

        fun scaledOffset(word: Int): Long = (word ushr 10 and 0xfff) * 8L

        fun branchTarget(at: Long, word: Int): Long = at + ((word shl 6) shr 6) * 4L

        fun literalAddress(at: Long, word: Int): Long = at + ((word shl 8) shr 13) * 4L

        fun pageAddress(at: Long, word: Int): Long {
            val pages = (word shl 8 shr 13) shl 2 or (word ushr 29 and 3)
            return (at and -4096L) + pages * 4096L
        }

        /** The address of the pointer that the stub at [at] jumps through, or null for another form. */
        fun stubPointer(at: Long, data: SliceBytes, offset: Int): Long? {
            val first = data.s32(offset)
            val load = data.s32(offset + 4)
            val jump = data.s32(offset + 8)
            if (jump and BR_MASK != BR || base(jump) != target(load)) return null
            return when {
                first and ADRP_MASK == ADRP && load and LDR_MASK == LDR && base(load) == target(first) -> pageAddress(at, first) + scaledOffset(load)
                first == NOP && load and LDR_LITERAL_MASK == LDR_LITERAL -> literalAddress(at + 4, load)
                else -> null
            }
        }
    }
}
