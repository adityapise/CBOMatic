package dev.cbomatic.analyzers.macho

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Little-endian bytes. */
internal class Out {
    private val out = ByteArrayOutputStream()
    val size: Int get() = out.size()

    fun u8(vararg values: Int) = apply { values.forEach(out::write) }

    fun u16(vararg values: Int) = apply { values.forEach { u8(it and 0xff, it shr 8 and 0xff) } }

    fun u32(vararg values: Int) = apply { values.forEach { u16(it and 0xffff, it ushr 16) } }

    fun u64(vararg values: Long) = apply { values.forEach { u32(it.toInt(), (it ushr 32).toInt()) } }

    fun raw(bytes: ByteArray) = apply { out.writeBytes(bytes) }

    fun uleb(value: Long) = apply {
        var rest = value
        do {
            val low = (rest and 0x7f).toInt()
            rest = rest ushr 7
            u8(if (rest != 0L) low or 0x80 else low)
        } while (rest != 0L)
    }

    fun text(text: String) = raw(text.toByteArray()).u8(0)

    fun name16(text: String) = raw(text.toByteArray().copyOf(16))

    fun pad(to: Int) = apply { while (size % to != 0) u8(0) }

    fun bytes(): ByteArray = out.toByteArray()
}

internal object Asm {
    const val RET = 0xd65f03c0.toInt()
    const val NOP = 0xd503201f.toInt()

    fun bl(at: Long, target: Long): Int = 0x94000000.toInt() or ((target - at) / 4).toInt().and(0x3ffffff)

    fun b(at: Long, target: Long): Int = 0x14000000 or ((target - at) / 4).toInt().and(0x3ffffff)

    fun adrp(at: Long, register: Int, target: Long): Int {
        val pages = ((target shr 12) - (at shr 12)).toInt()
        return 0x90000000.toInt() or (pages and 3 shl 29) or (pages shr 2 and 0x7ffff shl 5) or register
    }

    fun ldr(to: Int, from: Int, target: Long): Int = 0xf9400000.toInt() or ((target and 0xfff).toInt() / 8 shl 10) or (from shl 5) or to

    fun literal(at: Long, to: Int, target: Long): Int = 0x58000000 or (((target - at) / 4).toInt() and 0x7ffff shl 5) or to

    fun br(register: Int): Int = 0xd61f0000.toInt() or (register shl 5)

    /** The usual stub, and the short one for a pointer that is near. */
    fun stub(at: Long, slot: Long): List<Int> = listOf(adrp(at, 16, slot), ldr(16, 16, slot), br(16))

    fun nearStub(at: Long, slot: Long): List<Int> = listOf(NOP, literal(at + 4, 16, slot), br(16))
}

/**
 * A small arm64 program: `__TEXT` with `__text` at [TEXT] and then `__stubs`, `__DATA` with `__got` over its whole
 * length, and `__LINKEDIT`. By default two slots, bound by opcodes (`__DATA` is segment 1), with a stub each, and a `ret`.
 */
internal class MachoBuilder {
    var code: List<Int> = listOf(Asm.RET)
    var stubWords: ((at: Long) -> List<Int>)? = null
    var stubCount = 2
    var stubSize = 12
    var dataPages = 1
    val data = HashMap<Int, Long>()
    var dylibs = listOf("/usr/lib/libSystem.B.dylib")

    /** Null leaves the whole command out. */
    var bind: ByteArray? = Out().u8(0x11, 0x51, 0x71).uleb(0).u8(0x40).text("_one").u8(0x90, 0x41).text("_two").u8(0x90, 0).bytes()
    var lazy = ByteArray(0)
    var weak = ByteArray(0)
    var chained: ByteArray? = null
    var starts: ByteArray? = null
    var dataInCode: ByteArray? = null
    var encryption: Triple<Int, Int, Int>? = null
    val extra = ArrayList<ByteArray>()
    var fileType = 2
    var cpu = 0x0100000c
    var subtype = 0
    var textFlags = 0x80000400.toInt()

    val textSize: Int get() = (stubs - BASE + stubCount * stubSize).toInt().roundUp(PAGE)
    val stubs: Long get() = BASE + (TEXT + code.size * 4).roundUp(16)
    val dataAddress: Long get() = BASE + textSize
    val dataOffset: Int get() = textSize
    val linkOffset: Int get() = textSize + dataPages * PAGE

    fun stub(index: Int): Long = stubs + index * stubSize

    fun at(word: Int): Long = BASE + TEXT + word * 4L

    fun build(): ByteArray {
        val link = Out()
        fun place(bytes: ByteArray): IntArray {
            link.pad(8)
            return intArrayOf(linkOffset + link.size, bytes.size).also { link.raw(bytes) }
        }
        val commands = ArrayList<ByteArray>()
        val stubBytes = Out()
        for (i in 0 until stubCount) {
            stubBytes.u32(*(stubWords?.invoke(stub(i)) ?: Asm.stub(stub(i), dataAddress + i * 8)).toIntArray())
        }
        bind?.let {
            val b = place(it)
            val l = place(lazy)
            val w = if (weak.isEmpty()) intArrayOf(0, 0) else place(weak)
            commands += command(0x80000022.toInt(), Out().u32(0, 0, b[0], b[1], w[0], w[1], l[0], l[1], 0, 0).bytes())
        }
        fun linked(command: Int, bytes: ByteArray?) = bytes?.let { commands += command(command, Out().u32(*place(it)).bytes()) }
        linked(0x80000034.toInt(), chained)
        linked(0x26, starts)
        linked(0x29, dataInCode)
        encryption?.let { (offset, size, id) -> commands += command(0x2c, Out().u32(offset, size, id, 0).bytes()) }
        dylibs.forEach { commands += dylib(it) }
        commands += extra
        val sections = listOf(
            section("__text", "__TEXT", BASE + TEXT, code.size * 4L, textFlags, 0),
            section("__stubs", "__TEXT", stubs, stubCount * stubSize.toLong(), 0x80000408.toInt(), stubSize),
        )
        val all = listOf(
            segment("__TEXT", BASE, textSize.toLong(), 0, textSize.toLong(), sections),
            segment("__DATA", dataAddress, dataPages * PAGE.toLong(), dataOffset.toLong(), dataPages * PAGE.toLong(),
                listOf(section("__got", "__DATA", dataAddress, dataPages * PAGE.toLong(), 6, 0))),
            segment("__LINKEDIT", dataAddress + dataPages * PAGE, link.size.toLong().coerceAtLeast(1), linkOffset.toLong(), link.size.toLong()),
        ) + commands
        val bytes = Out().u32(0xfeedfacf.toInt(), cpu, subtype, fileType, all.size, all.sumOf { it.size }, 0, 0)
        all.forEach(bytes::raw)
        check(bytes.size <= TEXT) { "too many commands: ${bytes.size}" }
        val file = ByteBuffer.wrap(bytes.bytes().copyOf(linkOffset + link.size)).order(ByteOrder.LITTLE_ENDIAN)
        code.forEachIndexed { i, word -> file.putInt(TEXT + i * 4, word) }
        file.put((stubs - BASE).toInt(), stubBytes.bytes())
        data.forEach { (offset, value) -> file.putLong(dataOffset + offset, value) }
        file.put(linkOffset, link.bytes())
        return file.array()
    }

    /** Binds by chained fixups in the data segment; [pages] are the page starts. */
    fun chain(
        imports: List<Import>,
        pages: List<Int> = listOf(0),
        format: Int = 1,
        pointers: Int = 6,
        names: Out? = null,
        symbolsFormat: Int = 0,
        segmentOffset: Long = dataAddress - BASE,
    ) = apply {
        bind = null
        val starts = Out().u32(3, 0, 16, 0).u32(22 + pages.size * 2).u16(PAGE, pointers).u64(segmentOffset).u32(0).u16(pages.size)
        starts.u16(*pages.toIntArray()).pad(4)
        val pool = names ?: Out().u8(0)
        val table = Out()
        for (import in imports) {
            val name = import.at ?: pool.size.also { pool.text(import.name) }
            val weak = if (import.weak) 1 else 0
            when (format) {
                2 -> table.u32(import.ordinal and 0xff or (weak shl 8) or (name shl 9), import.addend.toInt())
                3 -> table.u64((import.ordinal and 0xffff).toLong() or (weak.toLong() shl 16) or (name.toLong() shl 32), import.addend)
                else -> table.u32(import.ordinal and 0xff or (weak shl 8) or (name shl 9))
            }
        }
        val importsAt = 32 + starts.size
        chained = Out().u32(0, 32, importsAt, importsAt + table.size, imports.size, format, symbolsFormat, 0)
            .raw(starts.bytes()).raw(table.bytes()).raw(pool.bytes()).bytes()
    }

    /** [at] is the place of the name in the pool, when it is not to be added. */
    class Import(val name: String, val ordinal: Int = 1, val weak: Boolean = false, val addend: Long = 0, val at: Int? = null)

    companion object {
        const val BASE = 0x100000000L
        const val PAGE = 0x1000
        const val TEXT = 0x800

        fun bound(ordinal: Int, next: Int = 0, addend: Int = 0): Long =
            Long.MIN_VALUE or (next.toLong() / 4 shl 51) or (addend.toLong() shl 24) or ordinal.toLong()

        fun rebased(target: Long, next: Int = 0): Long = (next.toLong() / 4 shl 51) or target

        fun command(id: Int, body: ByteArray): ByteArray = Out().raw(body).pad(8).bytes().let { Out().u32(id, it.size + 8).raw(it).bytes() }

        fun dylib(name: String, id: Int = 0xc): ByteArray = command(id, Out().u32(24, 2, 0x10000, 0x10000).text(name).bytes())

        fun section(name: String, segment: String, address: Long, size: Long, flags: Int, reserved2: Int): ByteArray =
            Out().name16(name).name16(segment).u64(address, size).u32(0, 0, 0, 0, flags, 0, reserved2, 0).bytes()

        fun segment(name: String, address: Long, size: Long, offset: Long, fileSize: Long, sections: List<ByteArray> = emptyList()): ByteArray {
            val body = Out().name16(name).u64(address, size, offset, fileSize).u32(5, 5, sections.size, 0)
            sections.forEach(body::raw)
            return command(0x19, body.bytes())
        }

        class Slice(val cpu: Int, val subtype: Int, val bytes: ByteArray, val offset: Long? = null, val size: Long? = null)

        fun fat(slices: List<Slice>, wide: Boolean = false, count: Int = slices.size): ByteArray {
            val file = ByteBuffer.allocate(PAGE + slices.sumOf { it.bytes.size.roundUp(PAGE) })
            file.putInt(if (wide) 0xcafebabf.toInt() else 0xcafebabe.toInt()).putInt(count)
            var at = PAGE
            for (slice in slices) {
                file.putInt(slice.cpu).putInt(slice.subtype)
                val offset = slice.offset ?: at.toLong()
                val size = slice.size ?: slice.bytes.size.toLong()
                if (wide) file.putLong(offset).putLong(size).putInt(12).putInt(0) else file.putInt(offset.toInt()).putInt(size.toInt()).putInt(12)
                file.put(at, slice.bytes)
                at += slice.bytes.size.roundUp(PAGE)
            }
            return file.array()
        }

        fun Int.roundUp(to: Int): Int = (this + to - 1) / to * to
    }
}

/** Everything that was read, as text: two equal results give the same one. */
internal fun MachoFile.render(): String = buildString {
    appendLine("$slices $problems $steps")
    val image = image ?: return@buildString
    appendLine("${image.fileType} ${image.segments} ${image.dylibs} ${image.builds} ${image.encrypted}")
    appendLine("${image.importsComplete} ${image.imports} ${image.slots} ${image.functions} ${image.dataInCode}")
    image.code?.let { appendLine("${it.complete} ${it.stubs} ${it.unresolvedStubs} ${it.uses} ${it.unresolvedCalls}") }
}
