package dev.cbomatic.analyzers.macho

import java.util.TreeMap

/** A command that names bytes elsewhere in the slice. */
internal class LinkData(val offset: Long, val size: Long)

/** Opcode streams of `LC_DYLD_INFO`. */
internal class DyldInfo(val bind: LinkData, val weakBind: LinkData, val lazyBind: LinkData)

/** The load commands of a slice. After a broken command nothing more is read and [complete] is false. */
internal class LoadCommands(private val data: SliceBytes, private val steps: Steps, private val problems: Problems) {
    val segments = ArrayList<MachoSegment>()
    val dylibs = ArrayList<MachoDylib>()
    val builds = ArrayList<MachoBuild>()
    var dyldInfo: DyldInfo? = null
        private set
    var chainedFixups: LinkData? = null
        private set
    var functionStarts: LinkData? = null
        private set
    var dataInCode: LinkData? = null
        private set
    var encrypted: MachoRange? = null
        private set
    var complete = true
        private set

    /** False when a section or a segment had to be left out. */
    var sectionsComplete = true
        private set

    private val once = HashSet<Int>()
    private val addresses = TreeMap<Long, Long>()
    private val fileBytes = TreeMap<Long, Long>()
    private val mapped = TreeMap<Long, MachoSegment>()

    /** The address of the first byte of the slice: where most offsets of the format count from. */
    val base: Long? get() = mapped.values.firstOrNull { it.fileOffset == 0L && it.fileSize > 0 }?.address

    /** The readable segment that holds all [length] bytes at [address] in the file. */
    fun segmentAt(address: Long, length: Long): MachoSegment? {
        val segment = mapped.floorEntry(address)?.value ?: return null
        val at = address - segment.address
        return segment.takeIf { length >= 0 && at <= it.fileSize && length <= it.fileSize - at }
    }

    /** True for an address in any segment, also where it is zeros that are not in the file. */
    fun isMapped(address: Long): Boolean = mapped.floorEntry(address)?.value?.let { address - it.address < it.size } ?: false

    fun offsetOf(segment: MachoSegment, address: Long): Long = segment.fileOffset + (address - segment.address)

    fun read() {
        complete = false
        val count = data.u32(16)
        val length = data.u32(20)
        val end = MachoReader.HEADER + length
        if (length > MAX_COMMANDS || end > data.size) throw MachoStop(MachoProblem.BAD_COMMAND)
        var at = MachoReader.HEADER.toLong()
        for (i in 0 until count) {
            steps.spend(1)
            if (end - at < 8) throw MachoStop(MachoProblem.BAD_COMMAND)
            val size = data.u32(at.toInt() + 4)
            if (size < 8 || size > end - at) throw MachoStop(MachoProblem.BAD_COMMAND)
            command(at.toInt(), size.toInt())
            at += size
        }
        complete = true
        encrypted?.let { if (it.start < end) problems.add(MachoProblem.BAD_ENCRYPTION) }
    }

    private fun command(at: Int, size: Int) {
        when (data.s32(at)) {
            SEGMENT_64 -> segment(at, size)
            LOAD_DYLIB -> dylib(at, size, MachoDylibKind.LOAD)
            LOAD_WEAK_DYLIB -> dylib(at, size, MachoDylibKind.WEAK)
            REEXPORT_DYLIB -> dylib(at, size, MachoDylibKind.REEXPORT)
            LOAD_UPWARD_DYLIB -> dylib(at, size, MachoDylibKind.UPWARD)
            LAZY_LOAD_DYLIB -> dylib(at, size, MachoDylibKind.LAZY)
            BUILD_VERSION -> build(at, size, 20) { MachoBuild(data.s32(at + 8), data.s32(at + 12), data.s32(at + 16)) }
            VERSION_MIN_MACOS -> versionMin(at, size, MachoBuild.MACOS)
            VERSION_MIN_IOS -> versionMin(at, size, MachoBuild.IOS)
            VERSION_MIN_TVOS -> versionMin(at, size, MachoBuild.TVOS)
            VERSION_MIN_WATCHOS -> versionMin(at, size, MachoBuild.WATCHOS)
            DYLD_INFO, DYLD_INFO_ONLY -> first(DYLD_INFO, size, 48) {
                fun stream(field: Int) = LinkData(data.u32(at + field), data.u32(at + field + 4))
                dyldInfo = DyldInfo(bind = stream(16), weakBind = stream(24), lazyBind = stream(32))
            }
            CHAINED_FIXUPS -> first(CHAINED_FIXUPS, size, 16) { chainedFixups = linkData(at) }
            FUNCTION_STARTS -> first(FUNCTION_STARTS, size, 16) { functionStarts = linkData(at) }
            DATA_IN_CODE -> first(DATA_IN_CODE, size, 16) { dataInCode = linkData(at) }
            ENCRYPTION_INFO, ENCRYPTION_INFO_64 -> encryption(at, size)
        }
    }

    private fun linkData(at: Int) = LinkData(data.u32(at + 8), data.u32(at + 12))

    private inline fun first(command: Int, size: Int, needed: Int, read: () -> Unit) {
        if (size < needed) throw MachoStop(MachoProblem.BAD_COMMAND)
        if (once.add(command)) read() else problems.add(MachoProblem.DUPLICATE_COMMAND)
    }

    /** The ranges of all encryption commands together: a second one must not uncover what the first one hides. */
    private fun encryption(at: Int, size: Int) {
        if (size < 20) throw MachoStop(MachoProblem.BAD_COMMAND)
        if (data.s32(at + 16) == 0) return
        problems.add(MachoProblem.ENCRYPTED)
        val start = data.u32(at + 8)
        val length = data.u32(at + 12)
        // Without a range that makes sense nothing is known to be readable.
        val sound = length > 0 && start + length <= data.size
        if (!sound) problems.add(MachoProblem.BAD_ENCRYPTION)
        val range = if (sound) MachoRange(start, start + length) else MachoRange(0, data.size.toLong())
        encrypted = encrypted?.let { MachoRange(minOf(it.start, range.start), maxOf(it.end, range.end)) } ?: range
    }

    private inline fun build(at: Int, size: Int, needed: Int, read: () -> MachoBuild) {
        if (size < needed) throw MachoStop(MachoProblem.BAD_COMMAND)
        steps.spend(Steps.KEPT)
        builds += read()
    }

    private fun versionMin(at: Int, size: Int, platform: Int) =
        build(at, size, 16) { MachoBuild(platform, data.s32(at + 8), data.s32(at + 12)) }

    private fun dylib(at: Int, size: Int, kind: MachoDylibKind) {
        steps.spend(Steps.KEPT)
        val offset = if (size < 12) size.toLong() else data.u32(at + 8)
        val end = minOf(at + size.toLong(), at + offset + MachoReader.MAX_NAME + 1).toInt()
        val stop = if (offset < 12 || offset >= size) null else data.textEnd(at + offset.toInt(), end)
        if (stop == null) {
            problems.add(MachoProblem.BAD_DYLIB)
        } else {
            steps.spend(stop - at - offset + 1)
        }
        dylibs += MachoDylib(stop?.let { data.text(at + offset.toInt(), it) }, kind)
    }

    private fun segment(at: Int, size: Int) {
        if (size < SEGMENT_SIZE) throw MachoStop(MachoProblem.BAD_COMMAND)
        steps.spend(Steps.KEPT)
        val address = data.s64(at + 24)
        val length = data.s64(at + 32)
        val fileOffset = data.s64(at + 40)
        val fileSize = data.s64(at + 48)
        val count = data.u32(at + 64)
        val listed = count <= (size - SEGMENT_SIZE) / SECTION_SIZE
        val sound = listed && address in 0..MAX_ADDRESS && length in 0..MAX_ADDRESS && address + length <= MAX_ADDRESS &&
            fileOffset in 0..data.size && fileSize in 0..data.size - fileOffset && fileSize <= length
        val apart = sound && isFree(addresses, address, address + length) && isFree(fileBytes, fileOffset, fileOffset + fileSize)
        if (!sound) problems.add(MachoProblem.BAD_SEGMENT) else if (!apart) problems.add(MachoProblem.OVERLAPPING_SEGMENTS)
        if (!apart) sectionsComplete = false
        val sections = ArrayList<MachoSection>()
        if (apart) {
            if (length > 0) addresses[address] = address + length
            if (fileSize > 0) fileBytes[fileOffset] = fileOffset + fileSize
            for (i in 0 until count.toInt()) section(at + SEGMENT_SIZE + i * SECTION_SIZE, address, address + length)?.let { sections += it }
        }
        val segment = MachoSegment(data.fixedName(at + 8), address, length, fileOffset, fileSize, apart, sections)
        segments += segment
        if (apart && length > 0) mapped[address] = segment
    }

    private fun section(at: Int, start: Long, end: Long): MachoSection? {
        steps.spend(Steps.KEPT)
        val address = data.s64(at + 32)
        val size = data.s64(at + 40)
        if (size != 0L && (address !in start..end || size !in 0..end - address)) {
            problems.add(MachoProblem.BAD_SECTION)
            sectionsComplete = false
            return null
        }
        return MachoSection(data.fixedName(at), data.fixedName(at + 16), address, size, data.s32(at + 64), data.s32(at + 72))
    }

    private companion object {
        const val SEGMENT_64 = 0x19
        const val LOAD_DYLIB = 0xc
        const val LAZY_LOAD_DYLIB = 0x20
        const val LOAD_WEAK_DYLIB = 0x80000018.toInt()
        const val REEXPORT_DYLIB = 0x8000001f.toInt()
        const val LOAD_UPWARD_DYLIB = 0x80000023.toInt()
        const val ENCRYPTION_INFO = 0x21
        const val ENCRYPTION_INFO_64 = 0x2c
        const val DYLD_INFO = 0x22
        const val DYLD_INFO_ONLY = 0x80000022.toInt()
        const val CHAINED_FIXUPS = 0x80000034.toInt()
        const val FUNCTION_STARTS = 0x26
        const val DATA_IN_CODE = 0x29
        const val VERSION_MIN_MACOS = 0x24
        const val VERSION_MIN_IOS = 0x25
        const val VERSION_MIN_TVOS = 0x2f
        const val VERSION_MIN_WATCHOS = 0x30
        const val BUILD_VERSION = 0x32

        /** Bytes of all commands together, many times what a large app has: a segment takes far more memory than file. */
        const val MAX_COMMANDS = 4L shl 20
        const val SEGMENT_SIZE = 72
        const val SECTION_SIZE = 80

        /** Far above every real address; sums of two addresses still fit in a [Long]. */
        const val MAX_ADDRESS = 1L shl 62

        /** The ranges in [taken] do not overlap, so only the last one that starts before [end] can reach into this one. */
        fun isFree(taken: TreeMap<Long, Long>, start: Long, end: Long): Boolean =
            start == end || (taken.lowerEntry(end)?.value ?: start) <= start
    }
}
