package dev.cbomatic.fixtures

import java.io.ByteArrayOutputStream

/**
 * Writes small ELF files byte by byte (A.18): ELF32 or ELF64, little or big endian, any number of program headers with
 * their segment bytes, and the hostile cases (lying `e_phnum` / `e_phoff` / `e_phentsize`, segments past the end,
 * truncated files). No section headers (`e_shoff = 0`, `e_shnum = 0`).
 */
class ElfBuilder(var is64: Boolean = true, var littleEndian: Boolean = true, var machine: Int = EM_AARCH64) {
    /** One program header; [data] is placed after the header table. Overrides replace the written offset or size. */
    class Segment(
        val type: Int,
        val flags: Int,
        val data: ByteArray,
        var offsetOverride: Long? = null,
        var fileSizeOverride: Long? = null,
    )

    val segments: MutableList<Segment> = mutableListOf()
    var type: Int = ET_DYN
    var phnumOverride: Int? = null
    var phoffOverride: Long? = null
    var phentsizeOverride: Int? = null

    /** Cut the finished file to this many bytes. */
    var truncateTo: Int? = null

    fun segment(type: Int, flags: Int, data: ByteArray, configure: Segment.() -> Unit = {}): ElfBuilder {
        segments += Segment(type, flags, data).apply(configure)
        return this
    }

    /** A read-only PT_LOAD holding NUL-separated strings. */
    fun rodata(vararg strings: String): ElfBuilder = segment(PT_LOAD, PF_R, strings.joinToString("\u0000", "\u0000", "\u0000").toByteArray(Charsets.ISO_8859_1))

    fun build(): ByteArray {
        val ehsize = if (is64) 64 else 52
        val phentsize = if (is64) 56 else 32
        val phoff = ehsize.toLong()
        var dataAt = phoff + phentsize.toLong() * segments.size
        val offsets = segments.map { s -> dataAt.also { dataAt += s.data.size } }
        val out = ByteArrayOutputStream()
        val w = Writer(out, littleEndian)
        out.write(byteArrayOf(0x7f, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte()))
        out.write(if (is64) 2 else 1)
        out.write(if (littleEndian) 1 else 2)
        out.write(1) // EI_VERSION
        out.write(ByteArray(9)) // OS ABI, ABI version, padding
        w.u16(type)
        w.u16(machine)
        w.u32(1) // e_version
        w.addr(0) // e_entry
        w.addr(phoffOverride ?: phoff)
        w.addr(0) // e_shoff
        w.u32(0) // e_flags
        w.u16(ehsize)
        w.u16(phentsizeOverride ?: phentsize)
        w.u16(phnumOverride ?: segments.size)
        w.u16(if (is64) 64 else 40) // e_shentsize
        w.u16(0) // e_shnum
        w.u16(0) // e_shstrndx
        segments.forEachIndexed { i, s ->
            val off = s.offsetOverride ?: offsets[i]
            val size = s.fileSizeOverride ?: s.data.size.toLong()
            if (is64) {
                w.u32(s.type); w.u32(s.flags); w.u64(off); w.u64(VADDR + off); w.u64(VADDR + off); w.u64(size); w.u64(size); w.u64(ALIGN)
            } else {
                w.u32(s.type); w.u32(off); w.u32(VADDR + off); w.u32(VADDR + off); w.u32(size); w.u32(size); w.u32(s.flags); w.u32(ALIGN)
            }
        }
        segments.forEach { out.write(it.data) }
        val bytes = out.toByteArray()
        return truncateTo?.let { bytes.copyOf(minOf(it, bytes.size)) } ?: bytes
    }

    private inner class Writer(private val out: ByteArrayOutputStream, private val le: Boolean) {
        fun bytes(v: Long, n: Int) {
            val order = if (le) 0 until n else (n - 1 downTo 0)
            for (i in order) out.write(((v ushr (8 * i)) and 0xff).toInt())
        }

        fun u16(v: Int) = bytes(v.toLong(), 2)
        fun u32(v: Int) = bytes(v.toLong() and 0xffffffffL, 4)
        fun u32(v: Long) = bytes(v, 4)
        fun u64(v: Long) = bytes(v, 8)
        fun addr(v: Long) = if (is64) u64(v) else u32(v)
    }

    companion object {
        const val PT_LOAD = 1
        const val PT_DYNAMIC = 2
        const val PT_NOTE = 4
        const val PF_X = 1
        const val PF_W = 2
        const val PF_R = 4
        const val ET_DYN = 3
        const val EM_386 = 3
        const val EM_ARM = 40
        const val EM_X86_64 = 62
        const val EM_AARCH64 = 183
        private const val VADDR = 0x10000L
        private const val ALIGN = 0x1000L
    }
}
