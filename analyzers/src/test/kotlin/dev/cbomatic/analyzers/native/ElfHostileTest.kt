package dev.cbomatic.analyzers.native

import dev.cbomatic.analyzers.native.NativeTestSupport.apk
import dev.cbomatic.analyzers.native.NativeTestSupport.runAll
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.fixtures.ElfBuilder
import dev.cbomatic.fixtures.ElfBuilder.Companion.PF_R
import dev.cbomatic.fixtures.ElfBuilder.Companion.PT_LOAD
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** §11.3: lying headers give a stable diagnostic code; nothing is allocated from a count before it is checked. */
class ElfHostileTest {
    private fun code(bytes: ByteArray): String = assertFailsWith<ElfMalformedException> { ElfReader.read(bytes) }.code

    private val good = ElfBuilder().rodata("OpenSSL 1.1.1w").build()

    @Test
    fun `not ELF, short header and bad ident`() {
        assertEquals(ElfReader.NOT_ELF, code("PK\u0003\u0004 not an elf".toByteArray()))
        assertEquals(ElfReader.HEADER_TRUNCATED, code(good.copyOf(40)))
        assertEquals(ElfReader.HEADER_TRUNCATED, code(good.copyOf(60)))
        assertEquals(ElfReader.BAD_IDENT, code(good.copyOf().also { it[4] = 3 }))
        assertEquals(ElfReader.BAD_IDENT, code(good.copyOf().also { it[5] = 0 }))
    }

    @Test
    fun `lying program-header count fails before any allocation from it`() {
        // 0xfffe headers of 0xffff bytes would be ~4 GiB; the check against the file size comes first.
        val b = ElfBuilder().rodata("x".repeat(10)).apply { phnumOverride = 0xfffe; phentsizeOverride = 0xffff }.build()
        assertEquals(ElfReader.PHDR_TRUNCATED, code(b))
        assertEquals(ElfReader.PHDR_TRUNCATED, code(ElfBuilder().rodata("abcdefgh").apply { phnumOverride = 2 }.build()))
    }

    @Test
    fun `program-header offset past the end or above 2^63`() {
        assertEquals(ElfReader.PHDR_TRUNCATED, code(ElfBuilder().rodata("abcdefgh").apply { phoffOverride = 1L shl 40 }.build()))
        assertEquals(ElfReader.PHDR_TRUNCATED, code(ElfBuilder().rodata("abcdefgh").apply { phoffOverride = -8 }.build()))
        assertEquals(ElfReader.PHDR_TRUNCATED, code(ElfBuilder(is64 = false).rodata("abcdefgh").apply { phoffOverride = 0xfffffff0L }.build()))
    }

    @Test
    fun `program-header entry too small and PN_XNUM`() {
        assertEquals(ElfReader.PHENTSIZE, code(ElfBuilder().rodata("abcdefgh").apply { phentsizeOverride = 8 }.build()))
        assertEquals(ElfReader.PHNUM_EXTENDED, code(ElfBuilder().rodata("abcdefgh").apply { phnumOverride = 0xffff }.build()))
    }

    @Test
    fun `segment past the end is skipped, segment running past the end is clipped`() {
        val past = ElfReader.read(ElfBuilder().segment(PT_LOAD, PF_R, ByteArray(8)) { offsetOverride = 1L shl 33 }.build())
        assertTrue(past.readOnlyRanges.isEmpty())
        assertEquals(listOf(ElfReader.SEGMENT_TRUNCATED), past.problems)

        val b = ElfBuilder().segment(PT_LOAD, PF_R, "\u0000OpenSSL 1.0.2u\u0000".toByteArray()) { fileSizeOverride = -1 }.build()
        val long = ElfReader.read(b)
        assertEquals(listOf(ElfReader.SEGMENT_TRUNCATED), long.problems)
        assertEquals(b.size.toLong(), long.readOnlyRanges.single().end)
    }

    @Test
    fun `a file cut inside its segment data is read up to the cut`() {
        val b = ElfBuilder().rodata("OpenSSL 1.1.1w", "padding-after").apply { truncateTo = 64 + 56 + 10 }.build()
        val image = ElfReader.read(b)
        assertEquals(listOf(ElfReader.SEGMENT_TRUNCATED), image.problems)
        assertEquals(b.size.toLong(), image.readOnlyRanges.single().end)
    }

    @Test
    fun `every prefix and every single-byte change fails cleanly or reads`() {
        val big = ElfBuilder(is64 = false, littleEndian = false).rodata("OpenSSL 1.1.1w", "X25519MLKEM768").rodata("more").build()
        for (n in 0..big.size) runCatching { ElfReader.read(big.copyOf(n)) }.exceptionOrNull()?.let { assertTrue(it is ElfMalformedException, "prefix $n: $it") }
        for (i in big.indices) {
            for (v in listOf(0x00, 0x7f, 0x80, 0xff)) {
                val m = big.copyOf().also { it[i] = v.toByte() }
                val r = runCatching { ElfReader.read(m).also { img -> ElfStrings.scan(m, img, Long.MAX_VALUE) { _, _ -> } } }
                r.exceptionOrNull()?.let { assertTrue(it is ElfMalformedException, "byte $i = $v: $it") }
            }
        }
    }

    @Test
    fun `analyzer turns a broken ELF into a FAILED diagnostic with a code, and ignores non-ELF files named so`() {
        val broken = ElfBuilder().rodata("abcdefgh").apply { phnumOverride = 0xfffe; phentsizeOverride = 0xffff }.build()
        val runs = runAll(apk(mapOf("lib/arm64-v8a/libbad.so" to broken, "assets/payload.so" to "not an elf at all".toByteArray())))
        val bad = runs.getValue("lib/arm64-v8a/libbad.so").result
        assertEquals(DiagnosticStatus.FAILED, bad.diagnostics.single().status)
        assertEquals(ElfReader.PHDR_TRUNCATED, bad.diagnostics.single().code)
        assertTrue(bad.findings.isEmpty())
        val notElf = runs.getValue("assets/payload.so")
        assertTrue(notElf.result.diagnostics.isEmpty() && notElf.result.findings.isEmpty())
        assertEquals(listOf("${ElfReader.NOT_ELF} assets/payload.so"), notElf.ctx.logged)
        // Both still publish their fact (presence matters for coverage), marked invalid.
        assertEquals(listOf(false), runs.getValue("lib/arm64-v8a/libbad.so").ctx.facts(NativeAnalyzer.NATIVE_LIBS).map { it.elfValid })
    }
}
