package dev.cbomatic.analyzers.macho

import dev.cbomatic.analyzers.macho.MachoBuilder.Companion.BASE
import dev.cbomatic.analyzers.macho.MachoBuilder.Companion.PAGE
import dev.cbomatic.analyzers.macho.MachoBuilder.Companion.Slice
import dev.cbomatic.analyzers.macho.MachoBuilder.Companion.TEXT
import dev.cbomatic.analyzers.macho.MachoBuilder.Companion.bound
import dev.cbomatic.analyzers.macho.MachoBuilder.Companion.command
import dev.cbomatic.analyzers.macho.MachoBuilder.Companion.dylib
import dev.cbomatic.analyzers.macho.MachoBuilder.Companion.fat
import dev.cbomatic.analyzers.macho.MachoBuilder.Companion.rebased
import dev.cbomatic.analyzers.macho.MachoBuilder.Companion.section
import dev.cbomatic.analyzers.macho.MachoBuilder.Companion.segment
import dev.cbomatic.analyzers.macho.MachoBuilder.Import
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The formats that our test app does not have, and files made to mislead or to exhaust the reader. */
class MachoReaderTest {
    private fun read(change: MachoBuilder.() -> Unit): MachoFile = MachoReader().read(MachoBuilder().apply(change).build())

    private fun image(vararg problems: MachoProblem, change: MachoBuilder.() -> Unit): MachoImage {
        val file = read(change)
        assertEquals(problems.toList(), file.problems)
        return assertNotNull(file.image)
    }

    private fun refused(problem: MachoProblem, bytes: ByteArray): MachoFile = MachoReader().read(bytes).also {
        assertEquals(listOf(problem), it.problems)
        assertNull(it.image)
        assertTrue(it.slices.none { slice -> slice.analysed })
    }

    private fun MachoImage.names() = slots.map { it.import.name }

    private fun MachoImage.uses() = assertNotNull(code).uses.map { "${it.kind} ${((it.address - BASE - TEXT) / 4)} ${it.slot.import.name}" }

    private fun patched(bytes: ByteArray, at: Int, value: Int) = bytes.also { ByteBuffer.wrap(it).order(ByteOrder.LITTLE_ENDIAN).putInt(at, value) }

    // Files and slices

    @Test
    fun `only the arm64 slice is read, and the others are named`() {
        val arm = MachoBuilder().build()
        val slices = listOf(Slice(X86_64, 3, arm), Slice(ARM64, 2, arm), Slice(12, 9, arm), Slice(ARM64, 0, arm), Slice(ARM64, 0, arm))
        for (wide in listOf(false, true)) {
            val file = MachoReader().read(fat(slices, wide))
            assertEquals(emptyList(), file.problems)
            val arches = listOf(MachoArch.X86_64, MachoArch.ARM64E, MachoArch.BITS_32, MachoArch.ARM64, MachoArch.ARM64)
            assertEquals(arches, file.slices.map { it.arch })
            assertEquals(listOf(false, false, false, true, false), file.slices.map { it.analysed })
            assertEquals(listOf("_one", "_two"), assertNotNull(file.image).names())
        }
    }

    @Test
    fun `without an arm64 slice there is a reason and no result`() {
        for ((cpu, subtype, arch) in listOf(
            Triple(X86_64, 3, MachoArch.X86_64), Triple(ARM64, 2, MachoArch.ARM64E), Triple(ARM64, 0x80000002.toInt(), MachoArch.ARM64E),
            Triple(12, 9, MachoArch.BITS_32), Triple(0x0200000c, 1, MachoArch.BITS_32), Triple(ARM64, 7, MachoArch.OTHER), Triple(0x01000012, 0, MachoArch.OTHER),
        )) {
            val bytes = MachoBuilder().also { it.cpu = cpu; it.subtype = subtype }.build()
            assertEquals(listOf(arch), refused(MachoProblem.NO_ARM64, bytes).slices.map { it.arch })
            assertEquals(listOf(arch), refused(MachoProblem.NO_ARM64, fat(listOf(Slice(cpu, subtype, bytes)))).slices.map { it.arch })
        }
        refused(MachoProblem.NO_ARM64, fat(emptyList()))
        val old = patched(MachoBuilder().build(), 0, 0xfeedface.toInt())
        assertEquals(MachoArch.BITS_32, refused(MachoProblem.NO_ARM64, old).slices.single().arch)
    }

    @Test
    fun `files that are something else`() {
        refused(MachoProblem.NOT_MACHO, ByteArray(0))
        refused(MachoProblem.NOT_MACHO, "PK\u0003\u0004 and more".toByteArray())
        // Java classes: version 61, the first one ever, and one with preview features.
        for (version in listOf(61, 45 or (3 shl 16), 65 or (0xffff shl 16))) {
            refused(MachoProblem.NOT_MACHO, ByteBuffer.allocate(64).putInt(0xcafebabe.toInt()).putInt(version).array())
        }
        refused(MachoProblem.BIG_ENDIAN, ByteBuffer.allocate(64).putInt(0xfeedfacf.toInt()).array())
        for (type in listOf(1, 4, 10, 12)) refused(MachoProblem.FILE_TYPE, MachoBuilder().also { it.fileType = type }.build())
    }

    @Test
    fun `broken fat files`() {
        val arm = MachoBuilder().build()
        refused(MachoProblem.TRUNCATED_HEADER, fat(emptyList()).copyOf(6))
        refused(MachoProblem.TRUNCATED_HEADER, fat(emptyList(), count = 32).copyOf(100))
        refused(MachoProblem.TOO_MANY_SLICES, fat(emptyList(), count = 33))
        refused(MachoProblem.TOO_MANY_SLICES, fat(emptyList(), wide = true, count = -1))
        refused(MachoProblem.SLICE_MISMATCH, fat(listOf(Slice(ARM64, 0, ByteArray(100)))))
        refused(MachoProblem.SLICE_MISMATCH, fat(listOf(Slice(ARM64, 0, MachoBuilder().also { it.cpu = X86_64 }.build()))))
        refused(MachoProblem.TRUNCATED_HEADER, fat(listOf(Slice(ARM64, 0, arm, size = 31))))
        val past = Slice(ARM64, 0, arm, size = arm.size * 100L)
        for (wrong in listOf(past, Slice(ARM64, 0, arm, offset = -1), Slice(ARM64, 0, arm, offset = 1L shl 40))) {
            val file = MachoReader().read(fat(listOf(wrong), wide = true))
            assertEquals(listOf(MachoProblem.SLICE_PAST_END, MachoProblem.NO_ARM64), file.problems)
            assertNull(file.image)
        }
        // A good slice after it is read.
        val file = MachoReader().read(fat(listOf(past, Slice(ARM64, 0, arm))))
        assertEquals(listOf(MachoProblem.SLICE_PAST_END), file.problems)
        assertEquals(listOf(false, true), file.slices.map { it.analysed })
        assertEquals(2, assertNotNull(file.image).slots.size)
    }

    // Load commands

    @Test
    fun `libraries keep their order and kind`() {
        val image = image(MachoProblem.BAD_DYLIB) {
            dylibs = emptyList()
            val ids = listOf(0xc, 0x80000018.toInt(), 0x8000001f.toInt(), 0x80000023.toInt(), 0x20)
            // The own name of a library takes no number.
            extra += dylib("/me", 0xd)
            ids.forEachIndexed { i, id -> extra += dylib("/lib$i", id) }
            extra += command(0xc, Out().u32(500, 0, 0, 0).bytes())
            extra += dylib("/last")
            bind = Out().u8(0x17, 0x71).uleb(0).u8(0x40).text("_x").u8(0x90, 0x16, 0x90).bytes()
        }
        assertEquals(listOf("/lib0", "/lib1", "/lib2", "/lib3", "/lib4", null, "/last"), image.dylibs.map { it.name })
        assertEquals(MachoDylibKind.entries + MachoDylibKind.LOAD + MachoDylibKind.LOAD, image.dylibs.map { it.kind })
        assertEquals(listOf("/last", null), image.slots.map { it.import.library })
    }

    @Test
    fun `platform and versions of new and old files`() {
        val image = image {
            extra += command(0x32, Out().u32(2, 0xf0000, 0x1a0000, 0).bytes())
            listOf(0x24, 0x25, 0x2f, 0x30).forEach { extra += command(it, Out().u32(it, 7).bytes()) }
        }
        assertEquals(MachoBuild(2, 0xf0000, 0x1a0000), image.builds.first())
        assertEquals(listOf(MachoBuild(1, 0x24, 7), MachoBuild(2, 0x25, 7), MachoBuild(3, 0x2f, 7), MachoBuild(4, 0x30, 7)), image.builds.drop(1))
    }

    @Test
    fun `a broken command ends the list, and nothing after it is trusted to be absent`() {
        for (broken in listOf(Out().u32(0x1b, 4), Out().u32(0x1b, 0), Out().u32(0x1b, -1), Out().u32(0x26, 8), Out().u32(0x19, 8))) {
            val image = image(MachoProblem.BAD_COMMAND) { extra += broken.bytes() }
            assertFalse(image.importsComplete)
            assertNull(image.code)
            assertEquals(listOf("_one", "_two"), image.names())
        }
        val many = patched(MachoBuilder().build(), 16, -1)
        assertEquals(listOf(MachoProblem.BAD_COMMAND), MachoReader().read(many).problems)
        val long = MachoReader().read(patched(MachoBuilder().build(), 20, -1))
        assertEquals(listOf(MachoProblem.BAD_COMMAND, MachoProblem.NO_BIND_DATA), long.problems)
        assertNull(assertNotNull(long.image).code)
    }

    @Test
    fun `an encryption command behind a broken one may be there, so no code is read`() {
        val image = image(MachoProblem.BAD_COMMAND) {
            extra += Out().u32(0x1b, 4).bytes()
            extra += command(0x2c, Out().u32(TEXT, 0x100, 1, 0).bytes())
        }
        assertNull(image.encrypted)
        assertNull(image.code)
    }

    @Test
    fun `more than four megabytes of commands are not read`() {
        val limit = 4 shl 20
        fun sized(size: Int) = MachoReader().read(patched(MachoBuilder().build().copyOf(limit + 64), 20, size))
        assertEquals(emptyList(), sized(limit).problems)
        val over = sized(limit + 1)
        assertEquals(listOf(MachoProblem.BAD_COMMAND, MachoProblem.NO_BIND_DATA), over.problems)
        assertEquals(emptyList(), assertNotNull(over.image).segments)
    }

    @Test
    fun `a second command of a kind is not used`() {
        val image = image(MachoProblem.DUPLICATE_COMMAND) { extra += command(0x22, ByteArray(40)) }
        assertEquals(listOf("_one", "_two"), image.names())
    }

    @Test
    fun `overlapping and broken segments are not read`() {
        fun more(address: Long, size: Long, offset: Long, fileSize: Long) =
            segment("__MORE", address, size, offset, fileSize, listOf(section("__text", "__MORE", address, 8, 0x400, 0)))
        // In addresses, and in file bytes only.
        for (overlap in listOf(more(BASE + 0x800, 0x1000, 0, 0), more(1L shl 40, 0x1000, 0x800, 0x100), more(0, 1L shl 40, 0, 0))) {
            val image = image(MachoProblem.OVERLAPPING_SEGMENTS) { extra += overlap }
            assertEquals(listOf(true, true, true, false), image.segments.map { it.mapped })
            assertFalse(assertNotNull(image.code).complete)
            assertEquals(listOf("_one", "_two"), image.names())
        }
        for (bad in listOf(more(-4096, 0x1000, 0, 0), more(1L shl 40, Long.MAX_VALUE, 0, 0), more(1L shl 40, 0x1000, 1L shl 30, 1), more(1L shl 40, 1, 0, 2))) {
            assertFalse(image(MachoProblem.BAD_SEGMENT) { extra += bad }.segments.last().mapped)
        }
        val count = segment("__MORE", 1L shl 40, 0x1000, 0, 0).also { patched(it, 64, 1 shl 30) }
        image(MachoProblem.BAD_SEGMENT) { extra += count }
        val section = segment("__MORE", 1L shl 40, 0x1000, 0, 0, listOf(section("__text", "__MORE", 1L shl 40, 0x1001, 0x400, 0)))
        assertFalse(assertNotNull(image(MachoProblem.BAD_SECTION) { extra += section }.code).complete)
    }

    // Encryption

    @Test
    fun `an encrypted file has no code, but not no calls`() {
        val image = image(MachoProblem.ENCRYPTED) {
            encryption = Triple(TEXT, 0x100, 1)
        }
        assertNull(image.code)
        assertEquals(listOf("_one", "_two"), image.names())
        assertEquals(MachoRange(TEXT.toLong(), TEXT + 0x100L), image.encrypted)
        assertNull(image.bytes(BASE + TEXT - 1, 2))
        assertEquals(1, image.bytes(BASE + TEXT - 1, 1)?.size)
        assertNull(image.bytes(BASE + TEXT + 0xff, 1))
        assertNotNull(image.bytes(BASE + TEXT + 0x100, 1))
    }

    @Test
    fun `an encrypted range that makes no sense hides everything`() {
        for (range in listOf(Triple(-1, 16, 1), Triple(TEXT, -1, 1), Triple(TEXT, 0, 1))) {
            val image = image(MachoProblem.ENCRYPTED, MachoProblem.BAD_ENCRYPTION, MachoProblem.BAD_BIND) { encryption = range }
            assertNull(image.code)
            assertFalse(image.importsComplete)
            assertNull(image.bytes(BASE, 1))
        }
        image(MachoProblem.ENCRYPTED, MachoProblem.BAD_ENCRYPTION) { encryption = Triple(16, 0x900, 1) }
        // A second command cannot take the first one back.
        val image = image(MachoProblem.ENCRYPTED) {
            encryption = Triple(TEXT, 0x100, 1)
            extra += command(0x2c, Out().u32(TEXT + 0x100, 8, 1, 0).bytes())
            extra += command(0x2c, Out().u32(TEXT, 0x100, 0, 0).bytes())
        }
        assertEquals(MachoRange(TEXT.toLong(), TEXT + 0x108L), image.encrypted)
    }

    @Test
    fun `encrypted bytes that are not code leave the code readable`() {
        val image = image(MachoProblem.ENCRYPTED) {
            code = listOf(0)
            code = listOf(Asm.bl(at(0), stub(1)))
            encryption = Triple(0x700, 0x100, 1)
        }
        assertEquals(listOf("BL 0 _two"), image.uses())
    }

    // Bind opcodes

    @Test
    fun `opcodes that repeat, skip and step back`() {
        val image = image {
            bind = Out()
                .u8(0x3e, 0x71).uleb(0x100).u8(0x48).text("_a").u8(0xc0).uleb(3).uleb(8)
                .u8(0x3f, 0xa0).uleb(16)
                .u8(0x3d, 0xb1)
                .u8(0x30, 0x60, 0x7e, 0x90)
                // Back to the start; the number for the addend -1 is as long as it can be.
                .u8(0x80).uleb(-0x160).u8(0x20, 1, 0x41).text("_b").u8(0x60).raw(ByteArray(9) { -1 }).u8(0x7f, 0x90, 0).bytes()
        }
        val slots = image.slots.map { Triple(it.address - image.segments[1].address, it.import.ordinal, it.addend) }
        assertEquals(
            listOf(
                Triple(0L, 1, -1L), Triple(0x100L, -2, 0L), Triple(0x110L, -2, 0L), Triple(0x120L, -2, 0L), Triple(0x130L, -1, 0L),
                Triple(0x148L, -3, 0L), Triple(0x158L, 0, -2L),
            ),
            slots,
        )
        assertEquals(listOf("_a" to false, "_a" to false, "_a" to false, "_a" to false, "_b" to true), image.imports.map { it.name to it.weak })
    }

    @Test
    fun `in lazy bind, a zero ends an entry and not the list`() {
        val image = image {
            lazy = Out().u8(0x71).uleb(16).u8(0x11, 0x40).text("_c").u8(0x90, 0, 0x71).uleb(24).u8(0x11, 0x41).text("_d").u8(0x90, 0, 0, 0).bytes()
        }
        assertEquals(listOf("_one", "_two", "_c", "_d"), image.names())
        assertEquals(listOf(false, true, false, true), image.slots.map { it.import.weak })
        // In the first list it does end the list.
        assertEquals(listOf("_one"), image { bind = Out().raw(checkNotNull(bind).copyOf(11)).u8(0, 0x41).text("_x").u8(0x90).bytes() }.names())
        // An entry does not get what the one before it had.
        val short = image(MachoProblem.BAD_BIND) { lazy = Out().u8(0x71).uleb(16).u8(0x11, 0x40).text("_c").u8(0x90, 0, 0x40).text("_d").u8(0x90).bytes() }
        assertEquals(listOf("_one", "_two", "_c"), short.names())
        assertFalse(short.importsComplete)
    }

    @Test
    fun `broken opcodes keep what was read before them`() {
        val bad = mapOf(
            byteArrayOf(0xd0.toByte(), 1) to MachoProblem.THREADED_BIND,
            byteArrayOf(0xe0.toByte()) to MachoProblem.BAD_BIND,
            byteArrayOf(0x52) to MachoProblem.BAD_BIND,
            byteArrayOf(0x20) to MachoProblem.BAD_BIND,
            ByteArray(11) { 0x80.toByte() } to MachoProblem.BAD_BIND,
            byteArrayOf(0x79, 0, 0x90.toByte()) to MachoProblem.BAD_BIND,
            // The last seven bytes of the data segment, and far behind it.
            Out().u8(0x71).uleb(PAGE - 7L).u8(0x90).bytes() to MachoProblem.BAD_BIND,
            Out().u8(0x71).uleb(-8).u8(0x90).bytes() to MachoProblem.BAD_BIND,
            byteArrayOf(0x40, 0x41) to MachoProblem.BAD_NAME,
            byteArrayOf(0x40, 0) to MachoProblem.BAD_NAME,
            Out().u8(0x40).text("n".repeat(16_385)).bytes() to MachoProblem.BAD_NAME,
            Out().u8(0x20).uleb(1L shl 32).bytes() to MachoProblem.BAD_ORDINAL,
        )
        for ((bytes, problem) in bad) {
            val image = image(problem) {
                bind = checkNotNull(bind).copyOf(18) + bytes
                lazy = Out().u8(0x71).uleb(16).u8(0x11, 0x40).text("_c").u8(0x90).bytes()
            }
            assertEquals(listOf("_one", "_two", "_c"), image.names())
            assertFalse(image.importsComplete)
        }
        // A library that is not there: the import stays, without a library.
        val image = image(MachoProblem.BAD_ORDINAL) { bind = Out().u8(0x12, 0x71, 0, 0x40).text("_x").u8(0x90).bytes() }
        assertEquals(MachoImport("_x", 2, null, false), image.imports.single())
        val longest = image { bind = Out().u8(0x11, 0x71, 0, 0x40).text("n".repeat(16_384)).u8(0x90).bytes() }
        assertEquals(16_384, longest.imports.single().name.length)
    }

    @Test
    fun `a huge number of repeats ends at the segment or at the budget`() {
        val end = image(MachoProblem.BAD_BIND) { bind = Out().raw(checkNotNull(bind).copyOf(18)).u8(0xc0).uleb(-1).uleb(0).bytes() }
        assertEquals(PAGE / 8, end.slots.size)
        // Each one goes back to the same place.
        val bytes = MachoBuilder().apply { bind = Out().raw(checkNotNull(bind).copyOf(18)).u8(0xc0).uleb(-1).uleb(-8).bytes() }.build()
        val file = MachoReader(1_000_000).read(bytes)
        assertEquals(listOf(MachoProblem.BUDGET), file.problems)
        assertTrue(file.steps in 999_900L..1_000_000L)
        assertEquals(3, assertNotNull(file.image).slots.size)
        // The budget that is used for real: almost six million slots are held until then, in the memory of a normal test.
        assertEquals(listOf(MachoProblem.BUDGET), MachoReader().read(bytes).problems)
    }

    @Test
    fun `two imports for one slot`() {
        val image = image(MachoProblem.SLOT_CONFLICT) { lazy = Out().u8(0x71, 8, 0x11, 0x40).text("_c").u8(0x90).bytes() }
        assertEquals(listOf("_one", "_c"), image.names())
        assertFalse(image.importsComplete)
        // The same import twice is no conflict.
        assertEquals(2, image { lazy = Out().u8(0x71, 0, 0x11, 0x40).text("_one").u8(0x90).bytes() }.slots.size)
    }

    // The weak table

    @Test
    fun `a slot that is only in the weak table is an import`() {
        val image = image {
            stubCount = 3
            code = listOf(0)
            code = listOf(Asm.bl(at(0), stub(2)))
            weak = Out().u8(0x71).uleb(16).u8(0x40).text("__Znwm").u8(0x51, 0x90, 0).bytes()
        }
        assertTrue(image.importsComplete)
        assertEquals(listOf("_one", "_two", "__Znwm"), image.names())
        assertEquals(MachoImport("__Znwm", MachoImport.WEAK_LOOKUP, null, false), image.imports.last())
        assertEquals(listOf("BL 0 __Znwm"), image.uses())
    }

    @Test
    fun `the other tables win over the weak one`() {
        val image = image {
            lazy = Out().u8(0x71).uleb(16).u8(0x11, 0x40).text("_lazy").u8(0x90, 0).bytes()
            // A definition of the file itself, which binds nothing; then all three slots that are taken, and a free one.
            weak = Out().u8(0x48).text("_strong").u8(0x40).text("_w").u8(0x71, 0, 0xc0, 4, 0, 0).bytes()
        }
        assertEquals(listOf("_one", "_two", "_lazy", "_w"), image.names())
        assertEquals(image.names(), image.imports.map { it.name })
        assertTrue(image.importsComplete)
    }

    @Test
    fun `a broken weak table makes the list incomplete`() {
        val good = Out().u8(0x71).uleb(16).u8(0x40).text("_w").u8(0x90).bytes()
        for ((bytes, problem) in listOf(
            byteArrayOf(0xe0.toByte()) to MachoProblem.BAD_BIND,
            byteArrayOf(0xd0.toByte(), 1) to MachoProblem.THREADED_BIND,
            // This table has no libraries.
            byteArrayOf(0x11) to MachoProblem.BAD_BIND,
            byteArrayOf(0x20, 1) to MachoProblem.BAD_BIND,
            byteArrayOf(0x3e) to MachoProblem.BAD_BIND,
            byteArrayOf(0x40, 0x41) to MachoProblem.BAD_NAME,
            // Two names for one slot in this table.
            Out().u8(0x71).uleb(16).u8(0x40).text("_x").u8(0x90).bytes() to MachoProblem.SLOT_CONFLICT,
        )) {
            val image = image(problem) { weak = good + bytes }
            assertEquals(listOf("_one", "_two", if (problem == MachoProblem.SLOT_CONFLICT) "_x" else "_w"), image.names())
            assertFalse(image.importsComplete)
        }
        // Without the first table there is still the weak one.
        val image = image(MachoProblem.BAD_BIND) { bind = byteArrayOf(0xe0.toByte()); weak = good }
        assertEquals(listOf("_w"), image.names())
        assertFalse(image.importsComplete)
    }

    @Test
    fun `without bind data there is a reason`() {
        val image = image(MachoProblem.NO_BIND_DATA) { bind = null }
        assertFalse(image.importsComplete)
        assertEquals(2, assertNotNull(image.code).unresolvedStubs)
        val both = image(MachoProblem.DUPLICATE_COMMAND) {
            chain(listOf(Import("_new")))
            data[0] = bound(0)
            bind = MachoBuilder().bind
        }
        assertEquals(listOf("_new"), both.names())
    }

    // Chained fixups

    @Test
    fun `the three import formats`() {
        for (format in 1..3) {
            val image = image {
                val imports = listOf(Import("_a", 1, addend = 5), Import("_b", 0, true), Import("_c", -1), Import("_d", -2), Import("_e", -3))
                chain(imports, format = format)
                for (i in 0 until 5) data[i * 8] = bound(i, if (i < 4) 8 else 0, addend = i)
            }
            assertEquals(listOf(1, 0, -1, -2, -3), image.slots.map { it.import.ordinal })
            assertEquals(listOf(false, true, false, false, false), image.slots.map { it.import.weak })
            assertEquals(listOf(if (format == 1) 0L else 5L, 1L, 2L, 3L, 4L), image.slots.map { it.addend })
            // Only a slot without an addend is the function itself.
            assertEquals(if (format == 1) 1 else 0, assertNotNull(image.code).stubs.size)
        }
        for (addend in listOf(-8L, 1L shl 40)) {
            val image = image { chain(listOf(Import("_a", addend = addend)), format = 3); data[0] = bound(0) }
            assertEquals(addend, image.slots.single().addend)
        }
        // More than 240 libraries: a low byte above 0xf0 is a special number in the first two formats only.
        val far = image(MachoProblem.BAD_ORDINAL) { chain(listOf(Import("_a", 0xf8)), format = 3); data[0] = bound(0) }
        assertEquals(0xf8, far.slots.single().import.ordinal)
    }

    @Test
    fun `chained formats that are not read have a reason`() {
        fun incomplete(problem: MachoProblem, slots: Int = 0, change: MachoBuilder.() -> Unit) {
            val image = image(problem) { data[0] = bound(0); change() }
            assertFalse(image.importsComplete)
            assertEquals(slots, image.slots.size, "$problem")
        }
        val one = listOf(Import("_a"))
        incomplete(MachoProblem.IMPORT_FORMAT) { chain(one, format = 4) }
        incomplete(MachoProblem.COMPRESSED_NAMES) { chain(one, symbolsFormat = 1) }
        for (format in listOf(1, 3, 7, 9, 12)) incomplete(MachoProblem.POINTER_FORMAT) { chain(one, pointers = format) }
        incomplete(MachoProblem.MULTI_START_PAGE, slots = 1) {
            dataPages = 2
            chain(one, listOf(0x8001, 0))
            data[PAGE] = bound(0)
        }
        incomplete(MachoProblem.BAD_FIXUPS) { chain(one, segmentOffset = 8) }
        incomplete(MachoProblem.BAD_FIXUPS) { chain(one); chained = checkNotNull(chained).copyOf(27) }
        // The offset of the starts, then the number of imports, then the number of segments.
        for ((at, value) in listOf(4 to -1, 16 to -1, 32 to 4, 40 to -1)) {
            val image = image(MachoProblem.BAD_FIXUPS) { data[0] = bound(0); chain(one); patched(checkNotNull(chained), at, value) }
            assertEquals(0, image.slots.size)
        }
        incomplete(MachoProblem.BAD_NAME) { chain(listOf(Import("_a", at = 5000))) }
        incomplete(MachoProblem.BAD_CHAIN) { chain(one); data[0] = bound(1) }
    }

    @Test
    fun `a chain does not leave its page`() {
        for ((first, next) in listOf(PAGE - 8 to 8, PAGE - 16 to 12, 0 to 16_380, PAGE - 4 to 0, 2 to 0)) {
            val image = image(MachoProblem.BAD_CHAIN) {
                dataPages = 5
                chain(listOf(Import("_a")), listOf(first, 0xffff, 0xffff, 0xffff, 0))
                data[first] = bound(0, next)
                data[4 * PAGE] = bound(0)
            }
            // The other pages are read.
            assertEquals(image.segments[1].address + 4 * PAGE, image.slots.last().address)
            assertEquals(if (first % 8 == 0) 2 else 1, image.slots.size)
        }
        // More pages than the segment has bytes for.
        image(MachoProblem.BAD_CHAIN) { chain(emptyList(), listOf(0, 0)) }
    }

    @Test
    fun `chained pointers`() {
        for (format in listOf(2, 6)) {
            val image = image {
                chain(listOf(Import("_a")), pointers = format)
                data[0] = bound(0, 8)
                data[8] = rebased(if (format == 2) BASE + TEXT else TEXT.toLong(), 8)
                data[16] = rebased(1L shl 35, 0)
                data[24] = BASE + TEXT
            }
            val at = image.segments[1].address
            assertEquals(MachoPointer.Import(image.slots.single()), image.pointer(at))
            assertEquals(MachoPointer.Address(BASE + TEXT), image.pointer(at + 8))
            // Outside every segment; on no chain; not at the start of one.
            for (offset in listOf(16, 24, 4)) assertNull(image.pointer(at + offset))
        }
    }

    // Code

    @Test
    fun `the forms of stubs and uses`() {
        val image = image {
            stubWords = { at -> if (at == stub(0)) Asm.stub(at, dataAddress) else Asm.nearStub(at, dataAddress + 8) }
            code = List(12) { Asm.NOP }
            code = listOf(
                Asm.bl(at(0), stub(0)), Asm.b(at(1), stub(1)),
                Asm.adrp(at(2), 8, dataAddress), Asm.ldr(9, 8, dataAddress + 8),
                Asm.literal(at(4), 3, dataAddress),
                // Another register, something between, and no import there.
                Asm.adrp(at(5), 8, dataAddress), Asm.ldr(9, 7, dataAddress), Asm.ldr(9, 8, dataAddress),
                Asm.adrp(at(8), 8, dataAddress), Asm.ldr(9, 8, dataAddress + 16),
                Asm.bl(at(10), at(0)), Asm.bl(at(11), stub(0) + 4),
            )
        }
        assertEquals(listOf("BL 0 _one", "B 1 _two", "LOAD 3 _two", "LOAD 4 _one"), image.uses())
        assertEquals(1, assertNotNull(image.code).unresolvedCalls)
        assertEquals(listOf("_one", "_two"), assertNotNull(image.code).stubs.map { it.slot.import.name })
    }

    @Test
    fun `other stubs are counted`() {
        fun unresolved(stub: (Long, Long) -> List<Int>) = image {
            code = listOf(0)
            code = listOf(Asm.bl(at(0), stub(0)))
            stubWords = { stub(it, dataAddress) }
        }.let { assertNotNull(it.code) }.also { assertEquals(listOf(2, 0, 0, 1), listOf(it.unresolvedStubs, it.stubs.size, it.uses.size, it.unresolvedCalls)) }
        unresolved { at, slot -> listOf(Asm.adrp(at, 16, slot), Asm.ldr(16, 17, slot), Asm.br(16)) }
        unresolved { at, slot -> listOf(Asm.adrp(at, 16, slot), Asm.ldr(17, 16, slot), Asm.br(16)) }
        unresolved { at, slot -> listOf(Asm.adrp(at, 16, slot), Asm.ldr(16, 16, slot), Asm.RET) }
        unresolved { at, slot -> listOf(Asm.adrp(at, 16, slot), Asm.ldr(16, 16, slot + 64), Asm.br(16)) }
        unresolved { at, slot -> listOf(Asm.RET, Asm.literal(at + 4, 16, slot), Asm.br(16)) }
        for (size in listOf(8, 14, 0)) {
            // The size of a stub is a field of the second section of the first segment.
            val file = MachoReader().read(patched(MachoBuilder().build(), STUBS_HEADER + 72, size))
            assertEquals(listOf(MachoProblem.BAD_STUBS), file.problems)
            assertFalse(assertNotNull(assertNotNull(file.image).code).complete)
        }
    }

    @Test
    fun `data between instructions is no code`() {
        val image = image {
            code = List(6) { 0 }
            code = List(6) { if (it == 2) Asm.adrp(at(2), 8, dataAddress) else if (it == 4) Asm.ldr(9, 8, dataAddress) else Asm.bl(at(it), stub(0)) }
            // The first half of word 1, and word 3.
            dataInCode = Out().u32(TEXT + 4).u16(2, 1).u32(TEXT + 12).u16(4, 1).bytes()
        }
        assertEquals(listOf("BL 0 _one", "BL 5 _one"), image.uses())
        assertEquals(2, image.dataInCode.size)
        val bad = image(MachoProblem.BAD_DATA_IN_CODE) { dataInCode = ByteArray(9) }
        assertFalse(assertNotNull(bad.code).complete)
    }

    @Test
    fun `function starts`() {
        fun starts(vararg problems: MachoProblem, bytes: Out?) = image(*problems) {
            code = List(6) { 0 }
            code = List(6) { Asm.bl(at(it), stub(0)) }
            starts = bytes?.bytes()
        }.let { image -> assertNotNull(image.code).uses.map { use -> use.functionStart?.let { (it - BASE - TEXT) / 4 } } }
        assertEquals(listOf(null, 1L, 1L, 1L, 4L, 4L), starts(bytes = Out().uleb(TEXT + 4L).uleb(12).u8(0, 4)))
        // A start before the section is not the function of its code.
        assertEquals(List(6) { null }, starts(bytes = Out().uleb(TEXT - 4L)))
        assertEquals(List(6) { null }, starts(bytes = null))
        // After an odd distance, what follows the last good start is not known.
        assertEquals(listOf(0L, 0L, null, null, null, null), starts(MachoProblem.BAD_FUNCTION_STARTS, bytes = Out().uleb(TEXT.toLong()).uleb(8).uleb(3).uleb(4)))
        assertEquals(List(6) { null }, starts(MachoProblem.BAD_FUNCTION_STARTS, bytes = Out().uleb(-4)))
    }

    @Test
    fun `sections that share code are read once`() {
        val (without, with) = listOf(0L, 16L).map { size ->
            val bytes = MachoBuilder().apply { code = List(4) { Asm.RET } }.build()
            // The stubs section becomes a second code section over the first one.
            val header = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
            header.putLong(STUBS_HEADER + 32, BASE + TEXT).putLong(STUBS_HEADER + 40, size).putInt(STUBS_HEADER + 64, 0x400)
            MachoReader().read(bytes).also { assertEquals(emptyList(), it.problems) }
        }
        assertEquals(without.steps, with.steps)
    }

    @Test
    fun `a file without a code section has a reason`() {
        val bytes = patched(patched(MachoBuilder().build(), STUBS_HEADER - 80 + 64, 0), STUBS_HEADER + 64, 8)
        val file = MachoReader().read(bytes)
        assertEquals(listOf(MachoProblem.NO_CODE_SECTION), file.problems)
        assertNull(assertNotNull(file.image).code)
    }

    @Test
    fun `bounded access`() {
        val image = image { data[0] = 0x0041424344L; data[PAGE - 8] = -1 }
        val at = image.segments[1].address
        assertEquals("DCBA", image.cString(at))
        assertNull(image.cString(at, 4))
        assertEquals("DCBA", image.cString(at, 5))
        // No zero before the end of the segment, though the file goes on.
        assertNull(image.cString(at + PAGE - 8))
        assertContentEquals("DC".toByteArray(), image.bytes(at, 2))
        assertNull(image.bytes(at + PAGE - 1, 2))
        for (address in listOf(0L, -1, Long.MIN_VALUE, Long.MAX_VALUE)) {
            assertNull(image.bytes(address, 1))
            assertNull(image.bytes(address, Int.MAX_VALUE))
            assertNull(image.cString(address, Int.MAX_VALUE))
            assertNull(image.pointer(address))
        }
        assertNull(image.bytes(at, -1))
    }

    @Test
    fun `a file cut anywhere is no surprise`() {
        val whole = MachoBuilder().apply { starts = Out().uleb(TEXT.toLong()).bytes(); dataInCode = ByteArray(8) }.build()
        for (size in whole.indices step 7) {
            val file = MachoReader().read(whole.copyOf(size))
            assertTrue(file.problems.isNotEmpty(), "$size")
            assertFalse(file.image?.let { it.importsComplete && it.code?.complete == true } ?: false, "$size")
        }
    }

    private companion object {
        const val ARM64 = 0x0100000c
        const val X86_64 = 0x01000007

        /** After the file header, the first segment and its first section. */
        const val STUBS_HEADER = 32 + 72 + 80
    }
}
