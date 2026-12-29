package dev.cbomatic.analyzers.macho

import dev.cbomatic.analyzers.macho.MachoBuilder.Companion.Slice
import dev.cbomatic.analyzers.macho.MachoBuilder.Companion.command
import dev.cbomatic.analyzers.macho.MachoBuilder.Companion.fat
import dev.cbomatic.analyzers.macho.MachoBuilder.Companion.section
import dev.cbomatic.analyzers.macho.MachoBuilder.Companion.segment
import dev.cbomatic.analyzers.macho.MachoBuilder.Import
import java.time.Duration
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.Assertions.assertTimeout
import org.junit.jupiter.api.function.ThrowingSupplier

/** Every loop over a size from the file is paid for: fixed numbers, and one step less is not enough. */
class MachoStepsTest {
    private fun steps(bytes: ByteArray, vararg problems: MachoProblem): Long {
        val file = MachoReader().read(bytes)
        assertEquals(problems.toList(), file.problems)
        assertEquals(file.render(), MachoReader(file.steps).read(bytes).render())
        val short = MachoReader(file.steps - 1).read(bytes)
        assertTrue(MachoProblem.BUDGET in short.problems, "one step less")
        assertTrue(short.steps < file.steps)
        return file.steps
    }

    private fun steps(vararg problems: MachoProblem, change: MachoBuilder.() -> Unit): Long = steps(MachoBuilder().apply(change).build(), *problems)

    private val base = steps {}

    private fun added(expected: Long, vararg problems: MachoProblem, change: MachoBuilder.() -> Unit) =
        assertEquals(expected, steps(*problems, change = change) - base)

    @Test
    fun `the whole of a small file`() {
        // Five commands; three segments, three sections and a library are kept; the name of the library.
        val commands = 5 + 7 * 16 + 27
        // The bytes of the opcodes, two imports, two slots.
        val imports = 19 + 2 * 128 + 2 * 16
        // Two stubs, kept; one instruction.
        val code = 2 * (1 + 16) + 1
        assertEquals((commands + imports + code).toLong(), base)
    }

    @Test
    fun `slices`() = assertEquals(
        base + 5,
        steps(fat(List(4) { Slice(0x01000007, 3, ByteArray(0)) } + Slice(0x0100000c, 0, MachoBuilder().build()))),
    )

    @Test
    fun `commands`() = added(100) { repeat(100) { extra += command(0x1b, ByteArray(0)) } }

    @Test
    fun `segments and sections`() = added(1 + 16 + 5 * 16) {
        extra += segment("__MORE", 1L shl 40, 0x1000, 0, 0, List(5) { section("__s", "__MORE", 1L shl 40, 8, 1, 0) })
    }

    @Test
    fun `libraries and their names`() = added(3 * (1 + 16 + 101)) { dylibs = dylibs + List(3) { "x".repeat(100) } }

    @Test
    fun `versions`() = added(2 * (1 + 16)) { repeat(2) { extra += command(0x25, Out().u32(0, 0).bytes()) } }

    @Test
    fun `opcode bytes`() = added(1000) { bind = Out().raw(ByteArray(1000) { 0x51 }).raw(checkNotNull(bind)).bytes() }

    @Test
    fun `lazy bind bytes, with the zeros at the end`() = added(3 + 6 + 1 + 100 + 128 + 16) {
        lazy = Out().u8(0x11, 0x71).uleb(16).u8(0x40).text("_tri").u8(0x90).raw(ByteArray(100)).bytes()
    }

    @Test
    fun `each repeated bind`() = added(1 + 2 + 1 + 300 * (1 + 16)) {
        bind = Out().raw(checkNotNull(bind).copyOf(18)).u8(0xc0).uleb(300).uleb(0).u8(0).bytes()
    }

    @Test
    fun `name bytes, also of the same import`() = added(10 * (1 + 1001 + 1 + 16) + 128) {
        val opcodes = Out().raw(checkNotNull(bind).copyOf(18))
        repeat(10) { opcodes.u8(0x40).text("n".repeat(1000)).u8(0x90) }
        bind = opcodes.u8(0).bytes()
    }

    @Test
    fun `weak bind, and each look at the slots that are taken`() = added(3 + 4 + 1 + 3 + 2 + 1 + 3 * 16 + 128 + 16) {
        // Three slots from the first one on: two are taken.
        weak = Out().u8(0x71).uleb(0).u8(0x51, 0x40).text("_w").u8(0xb0, 0xc0, 2, 0, 0).bytes()
    }

    /** The largest names, not of plain ASCII, that differ only in the last byte or not at all. */
    private fun longName(last: Int) = ByteArray(16_384) { -1 }.also { it[16_383] = last.toByte() }

    private fun quick(bytes: ByteArray, expected: Long, vararg problems: MachoProblem) {
        val file = assertTimeout(Duration.ofSeconds(LIMIT), ThrowingSupplier { MachoReader().read(bytes) })
        assertEquals(problems.toList(), file.problems)
        assertEquals(expected, file.steps)
    }

    @Test
    fun `a long name is looked up once, not for each change of the library`() {
        val times = 2_600_000
        val bytes = MachoBuilder().apply {
            dylibs = dylibs + "a"
            extra += segment("__BIG", 1L shl 40, 1L shl 40, 0, 0)
            // Read twice, so that the text is in two places.
            val opcodes = Out().u8(0x73, 0, 0x11, 0x40).raw(longName('a'.code)).u8(0, 0x90, 0x40).raw(longName('a'.code)).u8(0)
            bind = opcodes.raw(ByteArray(times * 4) { REBIND[it % 4] }).u8(0).bytes()
        }.build()
        // Another library and segment; the opcodes; two imports and the slots; two stubs that lead nowhere and one instruction.
        val before = 5 + 7 * 16 + 27 + (1 + 16 + 2) + (1 + 16)
        quick(bytes, before + 4 + 16_385 + 1 + 1 + 16_385 + times * 4L + 1 + 2 * 128 + (1 + times * 2L) * 16 + 2 + 1)
    }

    @Test
    fun `two long names for the same slots`() {
        val count = 700_000
        val bytes = MachoBuilder().apply {
            extra += segment("__BIG", 1L shl 40, 1L shl 40, 0, 0)
            val opcodes = Out().u8(0x11)
            for (i in 0 until 6) opcodes.u8(0x73, 0, 0x40).raw(longName('a'.code + i % 2)).u8(0, 0xc0).uleb(count.toLong()).u8(0)
            bind = opcodes.u8(0).bytes()
        }.build()
        val before = 5 + 7 * 16 + 27 + (1 + 16)
        // The number of repeats takes three bytes. The two stubs lead nowhere.
        val opcodes = 1 + 6 * (2 + 1 + 16_385 + 1 + 3 + 1) + 1
        quick(bytes, before + opcodes + 2 * 128 + 6L * count * (1 + 16) + 2 + 1, MachoProblem.SLOT_CONFLICT)
    }

    @Test
    fun `a weak table that goes over a million taken slots again and again`() {
        val slots = 1_000_000
        val bytes = MachoBuilder().apply {
            extra += segment("__BIG", 1L shl 40, 1L shl 40, 0, 0)
            bind = Out().u8(0x11, 0x73, 0, 0x40).text("_x").u8(0xc0).uleb(slots.toLong()).u8(0, 0).bytes()
            // 243 slots that are 32,792 bytes apart: each look is far from the one before it.
            val pass = Out().u8(0x73, 0, 0xc0).uleb(243).uleb(32_784).bytes()
            weak = Out().u8(0x40).text("_w").raw(ByteArray(330_000 * pass.size) { pass[it % pass.size] }).bytes()
        }.build()
        val before = 5 + 7 * 16 + 27 + (1 + 16) + 13 + 128 + slots * (1 + 16) + 4
        // A pass is 8 bytes and 243 looks. After 20,053 passes 327 steps are left: 8 bytes, 18 looks and one repeat.
        quick(bytes, before + 20_053L * (8 + 243 * (1 + 16)) + 8 + 18 * (1 + 16) + 1, MachoProblem.BUDGET)
    }

    /** Commands and code as in the default, and the smallest chained fixups: three segments, one page, no import. */
    private val chainedBase = 5L + 7 * 16 + 27 + 3 + 1 + 1 + 2 + 1

    private fun chained(expected: Long, vararg problems: MachoProblem, change: MachoBuilder.() -> Unit) =
        assertEquals(expected, steps(*problems) { chain(emptyList()); change() } - chainedBase)

    @Test
    fun `chained fixups without imports`() = chained(0) {}

    @Test
    fun `chain slots that are not bound`() = chained(99) {
        for (i in 0 until 100) data[i * 8] = MachoBuilder.rebased(0x800, if (i < 99) 8 else 0)
    }

    @Test
    fun `pages, with and without a chain`() = chained(9 + 1) {
        dataPages = 10
        chain(emptyList(), listOf(0, 0) + List(8) { 0xffff })
    }

    @Test
    fun `import entries that share a name`() = chained(500 + 1001 + 32 + 128) {
        chain(List(500) { Import("", at = 0) }, names = Out().text("n".repeat(1000)))
    }

    @Test
    fun `many entries with long names that share a hash`() {
        val entries = 1_000_000
        val bytes = MachoBuilder().apply {
            // "Aa" and "BB" have one hash. The second half of the pool repeats the first one.
            val pool = Out()
            repeat(2) {
                for (n in 0 until 256) pool.text("n".repeat(16_367) + (0 until 8).joinToString("") { if (n shr it and 1 == 0) "Aa" else "BB" })
            }
            chain(List(entries) { Import("", at = (if (it < 256) it else 256 + it % 256) * 16_384) }, names = pool)
        }.build()
        quick(bytes, chainedBase + entries + 512 * (16_384 + 32) + 256 * 128)
    }

    @Test
    fun `places without a name are paid for, too`() = chained(500 * (1 + 1 + 32), MachoProblem.BAD_NAME) {
        chain(List(500) { Import("", at = it) }, names = Out().raw(ByteArray(500)))
    }

    @Test
    fun `a name without an end is looked at once`() = chained(500 + 16_385 + 32, MachoProblem.BAD_NAME) {
        chain(List(500) { Import("", at = 0) }, names = Out().raw(ByteArray(20_000) { 'n'.code.toByte() }))
    }

    @Test
    fun `chained slots that are bound`() = chained(1 + 5 + 32 + 128 + 99 + 100 * 16 + 2 * 16) {
        chain(listOf(Import("_one")))
        for (i in 0 until 100) data[i * 8] = MachoBuilder.bound(0, if (i < 99) 8 else 0)
    }

    @Test
    fun `stubs that lead nowhere`() = added(100) { stubCount = 102 }

    @Test
    fun `instructions`() = added(10_000) { code = List(10_001) { Asm.RET } }

    @Test
    fun `uses that are kept`() = added(49 + 50 * 16) {
        code = List(50) { 0 }
        code = List(50) { Asm.bl(at(it), stub(0)) }
    }

    @Test
    fun `function starts`() = added(1 + (2 + 4) + 100 * (1 + 4) + 1) {
        starts = Out().uleb(0x800).apply { repeat(100) { uleb(4) } }.u8(0).bytes()
    }

    @Test
    fun `data in code`() = added(1 + 50 * 16) {
        dataInCode = Out().apply { repeat(50) { u32(0).u16(4, 1) } }.bytes()
    }

    @Test
    fun `a padded number is paid by the byte`() = added(9) {
        bind = Out().u8(0x60, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0).raw(checkNotNull(bind)).bytes()
    }

    private companion object {
        /** Seconds; without the rule under test, the files with long names take longer. For taken slots the steps tell. */
        const val LIMIT = 5L

        /** Library 1, bind, library 2, bind. */
        val REBIND = byteArrayOf(0x11, 0x90.toByte(), 0x12, 0x90.toByte())
    }
}
