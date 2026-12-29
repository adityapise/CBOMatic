package dev.cbomatic.analyzers.macho

/**
 * Own Mach-O reader: 64-bit little-endian files and the arm64 slice of fat files. It reads imports from the bind data
 * (never from the symbol table) and finds the code that uses them. Nothing in an encrypted range is read. Every count
 * and offset is checked before it is used, and every loop over a size from the file is charged to one budget of
 * [maxSteps] for the whole file. It never throws for a hostile file: see [MachoFile.problems].
 */
public class MachoReader(private val maxSteps: Long = DEFAULT_STEPS) {
    public fun read(bytes: ByteArray): MachoFile {
        val problems = Problems()
        val steps = Steps(maxSteps)
        val slices = ArrayList<MachoSlice>()
        var image: MachoImage? = null
        problems.stage {
            if (bytes.size < 4) throw MachoStop(MachoProblem.NOT_MACHO)
            when (val magic = big32(bytes, 0).toInt()) {
                FAT, FAT_64 -> {
                    val chosen = fat(bytes, magic == FAT_64, steps, problems, slices)
                    image = thin(bytes, slices[chosen], steps, problems)
                    slices[chosen] = slices[chosen].copy(analysed = image != null)
                }
                MAGIC_64_SWAPPED, MAGIC_32_SWAPPED -> {
                    val slice = MachoSlice(arch(bytes), 0, bytes.size.toLong(), analysed = false)
                    slices += slice
                    if (slice.arch != MachoArch.ARM64) throw MachoStop(MachoProblem.NO_ARM64)
                    image = thin(bytes, slice, steps, problems)
                    slices[0] = slice.copy(analysed = image != null)
                }
                MAGIC_64, MAGIC_32 -> throw MachoStop(MachoProblem.BIG_ENDIAN)
                else -> throw MachoStop(MachoProblem.NOT_MACHO)
            }
        }
        return MachoFile(slices, image, problems.toList(), steps.used)
    }

    /** Fills [slices] and gives the index of the first arm64 slice that lies in the file. */
    private fun fat(bytes: ByteArray, wide: Boolean, steps: Steps, problems: Problems, slices: MutableList<MachoSlice>): Int {
        if (bytes.size < FAT_HEADER) throw MachoStop(MachoProblem.TRUNCATED_HEADER)
        val count = big32(bytes, 4)
        // In a Java class these four bytes are the minor and the major version, and the first major version is 45.
        if (!wide && count and 0xffff >= JAVA_MAJOR) throw MachoStop(MachoProblem.NOT_MACHO)
        if (count > MAX_SLICES) throw MachoStop(MachoProblem.TOO_MANY_SLICES)
        val entry = if (wide) 32 else 20
        if (count * entry > bytes.size - FAT_HEADER) throw MachoStop(MachoProblem.TRUNCATED_HEADER)
        var chosen = -1
        for (i in 0 until count.toInt()) {
            steps.spend(1)
            val at = FAT_HEADER + i * entry
            val offset = if (wide) big64(bytes, at + 8) else big32(bytes, at + 8)
            val size = if (wide) big64(bytes, at + 16) else big32(bytes, at + 12)
            val arch = arch(big32(bytes, at).toInt(), big32(bytes, at + 4).toInt())
            slices += MachoSlice(arch, offset, size, analysed = false)
            val inside = offset >= 0 && size >= 0 && offset <= bytes.size && size <= bytes.size - offset
            if (!inside) problems.add(MachoProblem.SLICE_PAST_END)
            if (inside && chosen < 0 && arch == MachoArch.ARM64) chosen = i
        }
        if (chosen < 0) throw MachoStop(MachoProblem.NO_ARM64)
        return chosen
    }

    private fun thin(bytes: ByteArray, slice: MachoSlice, steps: Steps, problems: Problems): MachoImage? {
        val data = SliceBytes(bytes, slice.offset.toInt(), slice.size.toInt())
        if (data.size < HEADER) throw MachoStop(MachoProblem.TRUNCATED_HEADER)
        if (data.s32(0) != MAGIC_64 || arch(data.s32(4), data.s32(8)) != MachoArch.ARM64) throw MachoStop(MachoProblem.SLICE_MISMATCH)
        val fileType = data.s32(12)
        if (fileType !in FILE_TYPES) throw MachoStop(MachoProblem.FILE_TYPE)
        val load = LoadCommands(data, steps, problems)
        val loaded = problems.stage { load.read() } && load.complete
        data.encrypted = load.encrypted

        val imports = ImportReader(data, load, steps, problems)
        val imported = problems.stage { imports.read() } && imports.complete
        val slots = imports.sortedSlots()
        val importsComplete = loaded && imported && imports.complete
        val table = SlotTable(slots)
        val reader = CodeReader(data, load, table, steps, problems)
        problems.stage { reader.readFunctions() }
        val dataRead = problems.stage { reader.readDataInCode() }
        // After a broken command, one that says what is encrypted may follow.
        val coded = loaded && problems.stage { reader.readCode() }
        return MachoImage(
            fileType, load.segments, load.dylibs, load.builds, load.encrypted, imports.imports, slots, importsComplete,
            reader.result(dataRead && coded), reader.functions(), reader.dataInCode,
            MachoMemory(data, load, imports, table, importsComplete),
        )
    }

    public companion object {
        /** A first value, to be set again when large apps have been measured. */
        public const val DEFAULT_STEPS: Long = 100_000_000

        /** The longest name that is read, in bytes. */
        public const val MAX_NAME: Int = 16_384

        internal const val HEADER = 32
        private const val FAT = 0xcafebabe.toInt()
        private const val FAT_64 = 0xcafebabf.toInt()
        private const val MAGIC_64 = 0xfeedfacf.toInt()
        private const val MAGIC_32 = 0xfeedface.toInt()
        private const val MAGIC_64_SWAPPED = 0xcffaedfe.toInt()
        private const val MAGIC_32_SWAPPED = 0xcefaedfe.toInt()
        private const val FAT_HEADER = 8
        private const val JAVA_MAJOR = 45
        private const val MAX_SLICES = 32
        private const val CPU_ARM64 = 0x0100000c
        private const val CPU_X86_64 = 0x01000007
        private const val CPU_64_BIT = 0x01000000

        /** Program, library, dynamic linker, bundle. */
        private val FILE_TYPES = setOf(2, 6, 7, 8)

        private fun arch(cpu: Int, subtype: Int): MachoArch = when {
            cpu == CPU_X86_64 -> MachoArch.X86_64
            cpu == CPU_ARM64 -> when (subtype and 0xffffff) {
                0, 1 -> MachoArch.ARM64
                2 -> MachoArch.ARM64E
                else -> MachoArch.OTHER
            }
            // Includes arm64_32 of watches: 64-bit registers, but a 32-bit file.
            cpu and CPU_64_BIT == 0 -> MachoArch.BITS_32
            else -> MachoArch.OTHER
        }

        /** The architecture of a thin little-endian file. */
        private fun arch(bytes: ByteArray): MachoArch {
            if (big32(bytes, 0).toInt() == MAGIC_32_SWAPPED) return MachoArch.BITS_32
            if (bytes.size < HEADER) throw MachoStop(MachoProblem.TRUNCATED_HEADER)
            val data = SliceBytes(bytes, 0, bytes.size)
            return arch(data.s32(4), data.s32(8))
        }

        private fun big32(bytes: ByteArray, at: Int): Long = (0 until 4).fold(0L) { n, i -> n shl 8 or (bytes[at + i].toLong() and 0xff) }

        private fun big64(bytes: ByteArray, at: Int): Long = big32(bytes, at) shl 32 or big32(bytes, at + 4)
    }
}
