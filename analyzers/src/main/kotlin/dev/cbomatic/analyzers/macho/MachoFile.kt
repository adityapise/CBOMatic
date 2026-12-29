package dev.cbomatic.analyzers.macho

/** What could not be read, or not be trusted, in a Mach-O file. */
public enum class MachoProblem {
    /** Also a Java class, which starts with the same four bytes as a fat file. */
    NOT_MACHO,
    TRUNCATED_HEADER,
    BIG_ENDIAN,
    TOO_MANY_SLICES,
    SLICE_PAST_END,

    /** The slice holds another architecture than the table of the fat file says. */
    SLICE_MISMATCH,

    /** Nothing was analysed: [MachoFile.slices] names what is there instead. */
    NO_ARM64,

    /** An object file, a debug file or another kind that is never loaded as an app or a framework. */
    FILE_TYPE,
    BAD_COMMAND,

    /** A command that may be there once is there again; the first one is used. */
    DUPLICATE_COMMAND,
    BAD_SEGMENT,

    /** Two segments share addresses or file bytes; the later one is not read. */
    OVERLAPPING_SEGMENTS,
    BAD_SECTION,
    BAD_DYLIB,

    /** Part of the file is encrypted, as in every app from the App Store. */
    ENCRYPTED,
    BAD_ENCRYPTION,

    /** Neither bind opcodes nor chained fixups. */
    NO_BIND_DATA,
    BAD_BIND,
    THREADED_BIND,
    BAD_FIXUPS,
    IMPORT_FORMAT,
    COMPRESSED_NAMES,
    POINTER_FORMAT,
    MULTI_START_PAGE,
    BAD_CHAIN,
    BAD_NAME,

    /** An import from a library that the file does not list. */
    BAD_ORDINAL,

    /** One slot is bound to two different imports; the last one is used, as at load time. */
    SLOT_CONFLICT,
    NO_CODE_SECTION,
    BAD_STUBS,
    BAD_FUNCTION_STARTS,
    BAD_DATA_IN_CODE,

    /** The step budget is used up; what was read until then is there. */
    BUDGET,
}

public enum class MachoArch { ARM64, ARM64E, X86_64, BITS_32, OTHER }

/** One part of a fat file, or the whole of a thin one. [offset] and [size] are as the file says, also when wrong. */
public data class MachoSlice(val arch: MachoArch, val offset: Long, val size: Long, val analysed: Boolean)

/** `[start, end)`, in addresses or in bytes of the slice. */
public data class MachoRange(val start: Long, val end: Long)

public data class MachoSection(
    val name: String,
    val segment: String,
    val address: Long,
    val size: Long,
    val flags: Int,
    /** The size of one stub in a stub section. */
    val reserved2: Int,
) {
    val end: Long get() = address + size
    val isStubs: Boolean get() = flags and TYPE_MASK == SYMBOL_STUBS
    val isCode: Boolean get() = flags and (PURE_INSTRUCTIONS or SOME_INSTRUCTIONS) != 0

    public companion object {
        internal const val TYPE_MASK: Int = 0xff
        internal const val SYMBOL_STUBS: Int = 8
        internal const val PURE_INSTRUCTIONS: Int = Int.MIN_VALUE
        internal const val SOME_INSTRUCTIONS: Int = 0x400
    }
}

/** A segment, in the order of the file: bind data counts them. [fileOffset] is from the start of the slice. */
public data class MachoSegment(
    val name: String,
    val address: Long,
    val size: Long,
    val fileOffset: Long,
    val fileSize: Long,
    /** False for a broken or overlapping segment: no address in it can be read. */
    val mapped: Boolean,
    val sections: List<MachoSection>,
)

public enum class MachoDylibKind { LOAD, WEAK, REEXPORT, UPWARD, LAZY }

/** A library in ordinal order, from 1. [name] is null when it cannot be read; the entry still counts. */
public data class MachoDylib(val name: String?, val kind: MachoDylibKind)

/** Versions are `major << 16 | minor << 8 | patch`. */
public data class MachoBuild(val platform: Int, val minimumOs: Int, val sdk: Int) {
    public companion object {
        public const val MACOS: Int = 1
        public const val IOS: Int = 2
        public const val TVOS: Int = 3
        public const val WATCHOS: Int = 4
    }
}

/**
 * An imported symbol. [ordinal] counts [MachoImage.dylibs] from 1, or is one of the special values below; [library] is
 * the path of that library, and null for a special or unknown one.
 */
public data class MachoImport(val name: String, val ordinal: Int, val library: String?, val weak: Boolean) {
    public companion object {
        public const val SELF: Int = 0
        public const val MAIN_PROGRAM: Int = -1
        public const val FLAT: Int = -2
        public const val WEAK_LOOKUP: Int = -3
    }
}

/** The pointer at [address] is set to [import] plus [addend] when the file is loaded. */
public data class MachoSlot(val address: Long, val import: MachoImport, val addend: Long)

/** A jump through a slot, made by the linker. */
public data class MachoStub(val address: Long, val slot: MachoSlot)

public enum class MachoUseKind(public val isCall: Boolean) {
    /** `bl` to a stub. */
    BL(true),

    /** `b` to a stub: a call as the last act of a function. */
    B(true),

    /** The code reads the slot. What it does with it is not known: never a call. */
    LOAD(false),
}

/** [functionStart] is the function around [address], or null when it is not known. */
public data class MachoUse(val address: Long, val kind: MachoUseKind, val slot: MachoSlot, val functionStart: Long?)

public class MachoCode internal constructor(
    /** False when some code, or some data in it, could not be read: there may be more uses. */
    public val complete: Boolean,
    /** Stubs that lead to an import, by address. */
    public val stubs: List<MachoStub>,
    /** Stubs in another form, or without an import behind their pointer. */
    public val unresolvedStubs: Int,
    /** By address. */
    public val uses: List<MachoUse>,
    /** Calls into a stub section that reach no resolved stub. */
    public val unresolvedCalls: Int,
)

public sealed interface MachoPointer {
    public data class Address(val address: Long) : MachoPointer

    public data class Import(val slot: MachoSlot) : MachoPointer
}

/**
 * What [MachoReader] gives. A null [image] always has a reason in [problems]; an image with [problems] is partial.
 */
public class MachoFile internal constructor(
    public val slices: List<MachoSlice>,
    public val image: MachoImage?,
    /** Sorted, each once. */
    public val problems: List<MachoProblem>,
    /** Units of work, at most the budget. */
    public val steps: Long,
)

/** The arm64 slice. All addresses are those of the file, before it is moved at load time. */
public class MachoImage internal constructor(
    public val fileType: Int,
    public val segments: List<MachoSegment>,
    public val dylibs: List<MachoDylib>,
    public val builds: List<MachoBuild>,
    /** Bytes of the slice that are encrypted and were not read, or null. */
    public val encrypted: MachoRange?,
    /** From the bind data, each once, in the order of the file. */
    public val imports: List<MachoImport>,
    /** By address, one for each address. */
    public val slots: List<MachoSlot>,
    /** False when there may be more [imports] or [slots]. */
    public val importsComplete: Boolean,
    /** Null when the code cannot be read, or when it is not known what is encrypted. That is not the same as code without calls. */
    public val code: MachoCode?,
    /** Function starts, ascending. */
    public val functions: List<Long>,
    /** Addresses of data between instructions, sorted and apart. */
    public val dataInCode: List<MachoRange>,
    private val memory: MachoMemory,
) {
    /** [size] bytes at [address], or null if not all of them are in one segment of the file and readable. */
    public fun bytes(address: Long, size: Int): ByteArray? = memory.bytes(address, size)

    /** The text at [address] without its closing zero, or null if that is not within [maxBytes] readable bytes. */
    public fun cString(address: Long, maxBytes: Int = MachoReader.MAX_NAME): String? = memory.cString(address, maxBytes)

    /**
     * Where the eight-byte pointer at [address] leads, or null if that is not known. With chained fixups only a place on
     * a chain is a pointer; everything else is data.
     */
    public fun pointer(address: Long): MachoPointer? = memory.pointer(address)
}
