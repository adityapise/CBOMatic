package dev.cbomatic.analyzers.native

import dev.cbomatic.fixtures.ElfBuilder
import dev.cbomatic.fixtures.ElfBuilder.Companion.PF_R
import dev.cbomatic.fixtures.ElfBuilder.Companion.PF_W
import dev.cbomatic.fixtures.ElfBuilder.Companion.PF_X
import dev.cbomatic.fixtures.ElfBuilder.Companion.PT_LOAD
import dev.cbomatic.fixtures.ElfBuilder.Companion.PT_NOTE
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import net.fornwall.jelf.ElfFile

/** §5.6 own ELF reader: program headers only, compared with net.fornwall:jelf 0.12.0 (test dependency, MIT). */
class ElfReaderTest {
    private fun text(s: String) = s.toByteArray(Charsets.ISO_8859_1)

    /** Three small files: ELF64 LE AArch64, ELF32 LE ARM, ELF64 BE; R, R+X and RW loads plus a PT_NOTE. */
    private val samples: Map<String, ByteArray> = sortedMapOf(
        "elf64-le" to ElfBuilder(is64 = true, littleEndian = true, machine = ElfBuilder.EM_AARCH64)
            .segment(PT_LOAD, PF_R, text("\u0000OpenSSL 1.1.1w  11 Sep 2023\u0000"))
            .segment(PT_LOAD, PF_R or PF_X, ByteArray(64) { 0x90.toByte() })
            .segment(PT_LOAD, PF_R or PF_W, text("writable-data-here"))
            .segment(PT_NOTE, PF_R, ByteArray(16)).build(),
        "elf32-le" to ElfBuilder(is64 = false, littleEndian = true, machine = ElfBuilder.EM_ARM)
            .segment(PT_LOAD, PF_R or PF_X, text("\u0000BoringSSL third_party/boringssl\u0000"))
            .segment(PT_LOAD, PF_R or PF_W, ByteArray(32)).build(),
        "elf64-be" to ElfBuilder(is64 = true, littleEndian = false, machine = 8)
            .segment(PT_LOAD, PF_R, text("\u0000mbed TLS 3.6.2\u0000"))
            .segment(PT_LOAD, PF_R, text("\u0000X25519MLKEM768\u0000")).build(),
    )

    private data class Seg(val type: Int, val flags: Int, val offset: Long, val fileSize: Long)

    @Test
    fun `same PT_LOAD segments as jelf on three files`() {
        for ((name, bytes) in samples) {
            val jelf = ElfFile.from(bytes)
            val theirs = (0 until jelf.e_phnum).map { jelf.getProgramHeader(it) }.map { Seg(it.p_type, it.p_flags, it.p_offset, it.p_filesz) }
            val ours = ElfReader.read(bytes)
            assertEquals(theirs, ours.segments.map { Seg(it.type, it.flags, it.offset, it.fileSize) }, name)
            assertEquals(theirs.filter { it.type == PT_LOAD }, ours.segments.filter { it.isLoad }.map { Seg(it.type, it.flags, it.offset, it.fileSize) }, name)
            assertEquals(jelf.ei_class == ElfFile.CLASS_64, ours.is64, name)
            assertEquals(jelf.ei_data == ElfFile.DATA_LSB, ours.littleEndian, name)
            assertEquals(jelf.e_machine.toInt() and 0xffff, ours.machine, name)
            // The read-only bytes are jelf's non-writable PT_LOAD data.
            val roTheirs = theirs.indices.map { jelf.getProgramHeader(it) }.filter { it.p_type == PT_LOAD && !it.isWriteable }
                .flatMap { it.data.toList() }
            val roOurs = ours.readOnlyRanges.flatMap { r -> bytes.copyOfRange(r.start.toInt(), r.end.toInt()).toList() }
            assertEquals(roTheirs, roOurs, name)
        }
    }

    @Test
    fun `read-only means not writable, R and R+X, never RW`() {
        val image = ElfReader.read(samples.getValue("elf64-le"))
        val load = image.segments.filter { it.isLoad }
        assertEquals(listOf(true, true, false), load.map { it.isReadOnly })
        // R and R+X are adjacent in the file, so they merge into one range.
        assertEquals(1, image.readOnlyRanges.size)
        assertEquals(load[0].offset, image.readOnlyRanges.single().start)
        assertEquals(load[1].offset + load[1].fileSize, image.readOnlyRanges.single().end)
    }

    @Test
    fun `overlapping read-only segments are scanned once`() {
        val data = text("\u0000libsodium-1.0.20\u0000")
        val b = ElfBuilder().segment(PT_LOAD, PF_R, data).segment(PT_LOAD, PF_R, ByteArray(0)).build()
        val image = ElfReader.read(b)
        val twice = image.copy(readOnlyRanges = ElfReader.merge(image.readOnlyRanges + image.readOnlyRanges))
        val seen = mutableListOf<String>()
        ElfStrings.scan(b, twice, Long.MAX_VALUE) { _, s -> seen += s }
        assertEquals(listOf("libsodium-1.0.20"), seen)
    }

    @Test
    fun `strings of at least 6 printable characters, with file offsets`() {
        val b = ElfBuilder().rodata("short", "OpenSSL 3.0.15", "tab\there", "exactly").build()
        val image = ElfReader.read(b)
        val seen = mutableListOf<Pair<Long, String>>()
        ElfStrings.scan(b, image, Long.MAX_VALUE) { o, s -> seen += o to s }
        assertEquals(listOf("OpenSSL 3.0.15", "exactly"), seen.map { it.second })
        for ((o, s) in seen) assertEquals(s, String(b, o.toInt(), s.length, Charsets.ISO_8859_1))
    }

    @Test
    fun `a long run is cut into pieces of the maximum length`() {
        val b = ElfBuilder().rodata("A".repeat(10_000)).build()
        val pieces = mutableListOf<String>()
        ElfStrings.scan(b, ElfReader.read(b), Long.MAX_VALUE) { _, s -> pieces += s }
        assertEquals(listOf(4096, 4096, 1808), pieces.map { it.length })
    }

    @Test
    fun `the byte budget truncates the scan and says so`() {
        val b = ElfBuilder().rodata("first-string", "second-string").build()
        val image = ElfReader.read(b)
        val seen = mutableListOf<String>()
        val stats = ElfStrings.scan(b, image, 14) { _, s -> seen += s }
        assertTrue(stats.truncated)
        assertEquals(14, stats.bytesScanned)
        assertEquals(listOf("first-string"), seen)
        assertFalse(ElfStrings.scan(b, image, Long.MAX_VALUE) { _, _ -> }.truncated)
    }

    @Test
    fun `no program headers, no ranges`() {
        val image = ElfReader.read(ElfBuilder().build())
        assertTrue(image.segments.isEmpty())
        assertTrue(image.readOnlyRanges.isEmpty())
    }
}
