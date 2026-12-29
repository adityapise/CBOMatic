package dev.cbomatic.analyzers.hermes

import dev.cbomatic.analyzers.hermes.HbcImage.Companion.patch
import dev.cbomatic.analyzers.hermes.HbcImage.Fn
import dev.cbomatic.analyzers.hermes.HbcImage.Str
import dev.cbomatic.analyzers.material.HermesFiles
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.io.path.readLines
import kotlin.io.path.readText
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** The reader against the dumps of the real Hermes files, and against files made to mislead it. */
class HbcFileTest {
    private val sizes: Map<Pair<Int, String>, List<Int>> =
        javaClass.getResource("function-sizes.txt")!!.readText().lines().filter { it.isNotEmpty() && it[0] != '#' }
            .map { it.split(' ') }.associate { (v, file, list) -> (v.toInt() to file) to list.split(',').map(String::toInt) }

    @Test
    fun `strings and functions of the small files equal the dumps`() {
        for (version in HermesFiles.VERSIONS) {
            for (name in HermesFiles.small(version)) {
                val file = HbcFile.read(HermesFiles.binary(version, name))
                val dump = HermesFiles.root.resolve("dump/$version/$name.txt").readLines(Charsets.ISO_8859_1)
                val where = "$version/$name"
                assertEquals(version, file.version, where)
                assertEquals(0, file.trailingBytes, where)

                val strings = dump.mapNotNull { STRING.matchEntire(it) }.map { m ->
                    val (index, kind, from, _, text) = m.destructured
                    listOf(index, kind, from, text)
                }
                assertEquals(count(dump, "String"), file.strings.size, where)
                assertEquals(strings, file.strings.map { dumped(it) }, where)

                val functions = dump.mapNotNull { FUNCTION.matchEntire(it) }.map { m -> m.groupValues[1] to m.groupValues[2].toInt() }
                assertEquals(count(dump, "Function"), file.functions.size, where)
                val frames = dump.mapNotNull { FUNCTION.matchEntire(it) }.map { it.groupValues[3].toInt() }
                assertEquals(frames, file.functions.map { it.registers }, where)
                assertEquals(functions, file.functions.map { file.strings[it.name].text() to it.parameters }, where)
                assertEquals(sizes[version to name], file.functions.map { it.size }, where)
            }
        }
    }

    @Test
    fun `long has the strings and functions of its extract`() {
        for (version in HermesFiles.VERSIONS) {
            val file = HbcFile.read(HermesFiles.binary(version, "long"))
            val extract = HermesFiles.root.resolve("dump/$version/long.extract.txt").readLines()
            assertEquals(count(extract, "String"), file.strings.size)
            assertEquals(count(extract, "Function"), file.functions.size)
            val texts = file.strings.map { it.text() }.toSet()
            val generated = if (version == 96) "p%05d" else "s%05d"
            assertTrue((0 until 66_000).all { generated.format(it) in texts }, "$version")
            val quoted = extract.flatMap { line -> Regex("\"([^\"]*)\"").findAll(line).map { it.groupValues[1] } }
            assertTrue(quoted.isNotEmpty() && texts.containsAll(quoted), "$version $quoted")
            assertEquals(listOf("global" to 1, "read" to 3), file.functions.map { file.strings[it.name].text() to it.parameters })
            assertEquals(sizes[version to "long"], file.functions.map { it.size }, "$version")
        }
    }

    @Test
    fun `sections are in file order, apart and before the hash`() {
        for (version in HermesFiles.VERSIONS) {
            val bytes = HermesFiles.binary(version, "libs")
            val file = HbcFile.read(bytes)
            val ranges = file.sections.values.toList()
            assertEquals(file.sections.keys.sorted(), file.sections.keys.toList())
            assertEquals(128, ranges.first().offset)
            assertTrue(ranges.zipWithNext().all { (a, b) -> a.offset + a.size <= b.offset }, "$version")
            assertEquals(bytes.size - 20, ranges.last().offset + ranges.last().size)
            assertEquals(version == 96, HbcSection.OBJECT_VALUES in file.sections)
            assertEquals(version != 96, HbcSection.OBJECT_SHAPES in file.sections)
        }
    }

    @Test
    fun `the delta form is refused`() {
        for (version in HermesFiles.VERSIONS) {
            val bytes = HermesFiles.binary(version, "crypto")
            val delta = bytes.copyOf().also { for (i in 0 until 8) it[i] = it[i].toInt().inv().toByte() }
            assertEquals(HbcError.DELTA_FORM, assertFailsWith<HbcException> { HbcFile.read(delta) }.code)
        }
    }

    @Test
    fun `every cut length is refused`() {
        for (version in HermesFiles.VERSIONS) {
            val bytes = HermesFiles.binary(version, "flow")
            for (length in bytes.indices) {
                val expected = if (length < 8) HbcError.NOT_HERMES else HbcError.TRUNCATED
                assertEquals(expected, code(bytes.copyOf(length)), "$version cut at $length")
                // With a length field that agrees with the cut, the tables and offsets have to catch it.
                if (length >= 148) code(patch(bytes.copyOf(length), 32, length))
            }
        }
    }

    @Test
    fun `huge counts are refused before anything is allocated`() {
        for (version in HermesFiles.VERSIONS) {
            val bytes = HermesFiles.binary(version, "flow")
            val counts = listOf(40, 44, 48, 52, 56, 60, 64, 68, 72, 76, 80, 84, 88) + if (version == 96) listOf(96, 100) else listOf(100, 104)
            for (at in counts) {
                // The last two pass a 32-bit multiplication by 4 or 8 as 0.
                for (value in listOf(-1, Int.MAX_VALUE, 0x40000000, 0x20000000)) {
                    assertEquals(HbcError.SECTION_OUT_OF_RANGE, code(patch(bytes, at, value)), "$version count at $at = $value")
                }
            }
        }
    }

    @Test
    fun `the header fields are checked`() {
        for (version in HermesFiles.VERSIONS) {
            val bytes = HermesFiles.binary(version, "flow")
            val debug = if (version == 96) 104 else 108
            assertEquals(HbcError.NOT_HERMES, code(patch(bytes, 0, 0)))
            assertEquals(HbcError.UNSUPPORTED_VERSION, code(patch(bytes, 8, 95)))
            assertEquals(HbcError.UNSUPPORTED_VERSION, code(patch(bytes, 8, 100)))
            assertEquals(HbcError.TRUNCATED, code(patch(bytes, 32, bytes.size + 1)))
            assertEquals(HbcError.SECTION_OUT_OF_RANGE, code(patch(bytes, 32, 100)))
            assertEquals(HbcError.SECTION_OUT_OF_RANGE, code(patch(bytes, 32, 200)))
            assertEquals(HbcError.FUNCTION_OUT_OF_RANGE, code(patch(bytes, 36, 4)))
            assertEquals(HbcError.FUNCTION_OUT_OF_RANGE, code(patch(bytes, 40, 0)))
            assertEquals(HbcError.SECTION_OUT_OF_RANGE, code(patch(bytes, debug, 64)))
            assertEquals(HbcError.SECTION_OUT_OF_RANGE, code(patch(bytes, debug, bytes.size)))
            assertEquals(5, HbcFile.read(bytes + ByteArray(5)).trailingBytes)
        }
    }

    @Test
    fun `strings are read as they are, from the small and the overflow table`() {
        for (version in HermesFiles.VERSIONS) {
            val file = HbcFile.read(HbcImage(version).build())
            // An unpaired surrogate is not replaced.
            assertEquals(listOf("global", "\u0915\ud800", "long one"), file.strings.map { it.text() })
            assertEquals(listOf(6, 2, 8), file.strings.map { it.length })
            assertEquals(listOf("global" to 1, "\u0915\ud800" to 2), file.functions.map { file.strings[it.name].text() to it.parameters })
            assertEquals(listOf(4, 8), file.functions.map { it.size })
        }
    }

    @Test
    fun `strings outside the string storage are refused`() {
        for (version in HermesFiles.VERSIONS) {
            val image = HbcImage(version)
            val bytes = image.build()
            val small = image.smallStrings
            val overflow = image.overflowStrings
            fun entry(utf16: Int, offset: Int, length: Int) = utf16 or (offset shl 1) or (length shl 24)
            val hostile = listOf(
                patch(bytes, small, entry(0, 0x7fffff, 1)),
                patch(bytes, small, entry(0, 0, 254)),
                // 9 + 2 * 5 bytes do not fit, 9 + 5 would.
                patch(bytes, small, entry(1, 9, 5)),
                // Overflow index out of range.
                patch(bytes, small + 8, entry(0, 1, 255)),
                patch(bytes, small + 8, entry(0, 0x7fffff, 255)),
                patch(bytes, overflow, -1),
                patch(bytes, overflow + 4, -1),
                patch(patch(bytes, overflow + 4, Int.MIN_VALUE), small + 8, entry(1, 0, 255)),
            )
            hostile.forEachIndexed { i, it -> assertEquals(HbcError.STRING_OUT_OF_RANGE, code(it), "$version case $i") }
        }
    }

    @Test
    fun `functions outside their part of the file are refused`() {
        for (version in HermesFiles.VERSIONS) {
            fun image(vararg functions: Fn) = HbcImage(version).also { it.functions = functions.toList() }
            val one = image(Fn(), Fn(large = true))
            val bytes = one.build()
            val small = one.functionHeaders
            val large = one.largeHeaders.single()
            val smallSize = if (version == 96) 16 else 12
            val smallSizeAt = small + 4
            val sizeAt = large + if (version == 96) 8 else 12
            val nameAt = large + if (version == 96) 12 else 16
            // A large header past the end, in the string table, and not aligned.
            for (at in listOf(0xfffc, 128, large + 1)) {
                assertEquals(HbcError.FUNCTION_OUT_OF_RANGE, code(patch(bytes, small + smallSize, at)), "$version large at $at")
            }
            assertEquals(HbcError.FUNCTION_OUT_OF_RANGE, code(patch(bytes, large, 128)), "body in the tables")
            assertEquals(HbcError.FUNCTION_OUT_OF_RANGE, code(patch(bytes, large, -1)))
            assertEquals(HbcError.FUNCTION_OUT_OF_RANGE, code(patch(bytes, sizeAt, -1)))
            assertEquals(HbcError.FUNCTION_OUT_OF_RANGE, code(patch(bytes, smallSizeAt, 1000)))
            assertEquals(HbcError.STRING_OUT_OF_RANGE, code(patch(bytes, nameAt, 3)))
            assertEquals(HbcError.STRING_OUT_OF_RANGE, code(image(Fn(name = 3)).build()))
            assertEquals(HbcError.FUNCTION_OUT_OF_RANGE, code(image(Fn(size = 8), Fn(size = 8, at = 4)).build()), "partly shared")
            assertEquals(HbcError.FUNCTION_OUT_OF_RANGE, code(image(Fn(size = 8), Fn(size = 4, at = 0)).build()), "one in the other")
            assertEquals(HbcError.FUNCTION_OUT_OF_RANGE, code(image(Fn(size = 64), Fn(large = true), Fn(large = true)).build().let { b ->
                // Both small headers name the first large header.
                patch(b, small + 2 * smallSize, image(Fn(size = 64), Fn(large = true), Fn(large = true)).also { it.build() }.largeHeaders[0])
            }), "one large header twice")
            assertEquals(HbcError.FUNCTION_OUT_OF_RANGE, code(patch(bytes, sizeAt, large - one.bodies + 1)), "body on a large header")
        }
    }

    @Test
    fun `identical bodies may be shared`() {
        for (version in HermesFiles.VERSIONS) {
            val image = HbcImage(version)
            image.strings = listOf(Str("f"))
            image.functions = listOf(Fn(size = 8), Fn(size = 8, at = 0), Fn(size = 4), Fn(size = 8, at = 0, large = true))
            val functions = HbcFile.read(image.build()).functions
            assertEquals(1, listOf(0, 1, 3).map { functions[it].offset to functions[it].size }.toSet().size)
        }
    }

    @Test
    fun `the flags of a large header come from its last byte`() {
        // `choose` in `flow` has an exception handler; in 98 and 99 its header is a large one.
        for (version in listOf(98, 99)) {
            val file = HbcFile.read(HermesFiles.binary(version, "flow"))
            val handled = file.functions.filter { it.flags and 0x08 != 0 }.map { file.strings[it.name].text() }
            assertEquals(listOf("choose"), handled, "$version")
        }
    }

    private fun code(bytes: ByteArray): HbcError? =
        if (bytes.size >= 148 && runCatching { HbcFile.read(bytes) }.isSuccess) null else assertFailsWith<HbcException> { HbcFile.read(bytes) }.code

    private fun count(dump: List<String>, what: String): Int =
        dump.firstNotNullOf { Regex(" +$what count: (\\d+)").matchEntire(it) }.groupValues[1].toInt()

    /** A string as the dump writes it: a UTF-16 one as the hex of its bytes. */
    private fun dumped(s: HbcString): List<String> {
        val text = if (!s.isUtf16) {
            s.text()
        } else {
            val bytes = ByteBuffer.allocate(2 * s.length).order(ByteOrder.LITTLE_ENDIAN)
            s.text().forEach { bytes.putChar(it) }
            bytes.array().joinToString("") { "\\x%02X".format(it) }
        }
        return listOf(s.index.toString(), if (s.isUtf16) "UTF-16" else "ASCII", s.offset.toString(), text)
    }

    private companion object {
        val STRING = Regex("""[sio](\d+)\[(ASCII|UTF-16), (\d+)\.\.(-?\d+)](?: #[0-9A-F]+)?: (.*)""")
        val FUNCTION = Regex("""(?:NC )?(?:NC)?(?:Function|Constructor)<(.*)>\((\d+) params, (\d+) registers, .*\):""")
    }
}
