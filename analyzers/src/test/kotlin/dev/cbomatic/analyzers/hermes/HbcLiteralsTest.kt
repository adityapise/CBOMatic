package dev.cbomatic.analyzers.hermes

import dev.cbomatic.analyzers.hermes.HbcImage.Fn
import dev.cbomatic.analyzers.material.HermesFiles
import java.util.Locale
import kotlin.io.path.readLines
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The literals against the buffers `hermesc` itself prints, and against buffers made to mislead the reader. */
class HbcLiteralsTest {
    private val sections = mapOf(
        "Array Buffer:" to HbcSection.LITERAL_VALUES,
        "Literal Value Buffer:" to HbcSection.LITERAL_VALUES,
        "Object Key Buffer:" to HbcSection.OBJECT_KEYS,
        "Object Value Buffer:" to HbcSection.OBJECT_VALUES,
    )

    /** The lines under [title] in the dump, up to the next empty line or title. */
    private fun block(dump: List<String>, title: String): List<String> {
        val from = dump.indexOf(title)
        if (from < 0) return emptyList()
        return dump.drop(from + 1).takeWhile { it.isNotEmpty() && !it.endsWith(":") && !it.startsWith("Function") }
    }

    /** As the dump writes it; an int32 is printed without its sign. */
    private fun printed(literal: HbcLiteral): String = when (literal) {
        HbcLiteral.Null -> "null"
        HbcLiteral.Undefined -> "undefined"
        HbcLiteral.PrivateName -> "private name"
        is HbcLiteral.Bool -> "${literal.value}"
        is HbcLiteral.Integer -> "[int ${literal.value.toUInt()}]"
        is HbcLiteral.Real -> "[double ${String.format(Locale.ROOT, "%f", literal.value)}]"
        is HbcLiteral.Text -> "[String ${literal.string}]"
    }

    @Test
    fun `the whole buffers and shape tables are what the dumps print`() {
        for (version in HermesFiles.VERSIONS) {
            for (name in HermesFiles.small(version)) {
                val file = HbcFile.read(HermesFiles.binary(version, name))
                val dump = HermesFiles.root.resolve("dump/$version/$name.txt").readLines(Charsets.ISO_8859_1)
                for ((title, section) in sections) {
                    if (section !in file.sections || title == "Array Buffer:" && version != 96) continue
                    if (title == "Literal Value Buffer:" && version == 96) continue
                    val literals = assertNotNull(HbcLiterals(file).buffer(section), "$version/$name $title")
                    assertEquals(block(dump, title), literals.map(::printed), "$version/$name $title")
                }
                val literals = HbcLiterals(file)
                val shapes = (0 until literals.shapeCount()).map { i ->
                    literals.shape(i).let { "$i[${it.keyOffset}, ${it.count}]" }
                }
                assertEquals(block(dump, "Object Shape Table:"), shapes, "$version/$name")
            }
        }
    }

    /** Each literal instruction of the file with what it builds. */
    private fun constants(version: Int, name: String): Pair<HbcFile, List<HbcConstant>> {
        val file = HbcFile.read(HermesFiles.binary(version, name))
        val literals = HbcLiterals(file)
        val found = mutableListOf<HbcConstant>()
        val result = HbcCode.read(file) { _, instruction ->
            val constant = literals.of(instruction)
            assertEquals("WithBuffer" in instruction.opcode.name, constant != null, instruction.opcode.name)
            if (constant != null) found += constant
        }
        assertTrue(result.errors.all { it == null }, "$version/$name")
        return file to found
    }

    private fun texts(file: HbcFile, literals: List<HbcLiteral>): List<String> =
        literals.map { if (it is HbcLiteral.Text) file.strings[it.string].text() else printed(it) }

    @Test
    fun `every literal instruction of the real files reads`() {
        for (version in HermesFiles.VERSIONS) {
            for (name in HermesFiles.small(version)) {
                val (_, found) = constants(version, name)
                assertEquals(emptyList(), found.filterIsInstance<HbcConstant.Bad>(), "$version/$name")
            }
        }
    }

    @Test
    fun `metro has the dependencies 1 and 2, and ecb has the keys mode and padding`() {
        for (version in HermesFiles.VERSIONS) {
            val arrays = constants(version, "metro").second.filterIsInstance<HbcConstant.ArrayOf>()
            assertEquals(listOf(listOf(HbcLiteral.Integer(1), HbcLiteral.Integer(2))), arrays.map { it.elements }, "$version")

            val (file, found) = constants(version, "crypto")
            val keys = found.filterIsInstance<HbcConstant.ObjectOf>().map { texts(file, it.keys) }
            // 96 sets these two one by one: their values are not literals.
            if (version != 96) assertTrue(listOf("mode", "padding") in keys, "$version $keys")
        }
    }

    @Test
    fun `the values file has negative, fractional, boolean and nested literals`() {
        for (version in HermesFiles.VERSIONS) {
            val (file, found) = constants(version, "values")
            val values = found.flatMap {
                when (it) {
                    is HbcConstant.ArrayOf -> it.elements
                    is HbcConstant.ObjectOf -> it.values
                    is HbcConstant.Bad -> emptyList()
                }
            }
            assertTrue(HbcLiteral.Real(1.5) in values, "$version $values")
            assertTrue(texts(file, values).containsAll(listOf("CBC", "RSA", "one", "two")), "$version")
            // 96 keeps the other elements of this array out of the buffer.
            if (version != 96) {
                assertTrue(values.containsAll(listOf(HbcLiteral.Integer(-7), HbcLiteral.Bool(true), HbcLiteral.Bool(false))), "$version")
            }
        }
    }

    // Buffers made by hand.

    private fun each(test: (version: Int) -> Unit) = HermesFiles.VERSIONS.forEach(test)

    private fun bytes(vararg values: Int) = ByteArray(values.size) { values[it].toByte() }

    /** The array instruction: [count] elements from byte [offset] of the value buffer. */
    private fun array(version: Int, count: Int, offset: Int = 0): ByteArray =
        HbcAssembler(version).ins("NewArrayWithBufferLong", 0, 0, count.toLong(), offset.toLong())

    /** An object of [count] properties; in 98 and 99 [shape] 0 has the count and the key offset. */
    private fun objectAt(version: Int, count: Int = 1, key: Int = 0, value: Int = 0, shape: Int = 0): ByteArray {
        val asm = HbcAssembler(version)
        return if (version == 96) {
            asm.ins("NewObjectWithBufferLong", 0, 0, count.toLong(), key.toLong(), value.toLong())
        } else {
            asm.ins("NewObjectWithBufferLong", 0, shape.toLong(), value.toLong())
        }
    }

    /** What the literal instructions build, in a file with these buffers and one body with [code]. */
    private fun read(
        version: Int,
        vararg code: ByteArray,
        values: ByteArray = ByteArray(0),
        keys: ByteArray = ByteArray(0),
        objectValues: ByteArray = values,
        shapes: List<Pair<Int, Int>> = emptyList(),
        padding: Int = 0,
    ): List<HbcConstant?> {
        val asm = HbcAssembler(version)
        val body = code.fold(ByteArray(0), ByteArray::plus) + asm.ins("Ret", 0)
        val image = asm.image(Fn(code = body), Fn(size = padding, code = null))
        image.values = values
        image.keys = keys
        image.objectValues = objectValues
        image.shapes = shapes
        val file = HbcFile.read(image.build())
        val literals = HbcLiterals(file)
        val found = mutableListOf<HbcConstant?>()
        HbcCode.read(file) { function, instruction ->
            if (function.index == 0 && instruction.opcode.name != "Ret") found += literals.of(instruction)
        }
        assertEquals(code.size, found.size)
        return found
    }

    private fun bad(error: HbcLiteralError) = HbcConstant.Bad(error)

    @Test
    fun `tags of every type and a 12-bit count are decoded`() = each { version ->
        // null, true, false, int -2, undefined or u8 string 1, u16 string 2, u32 string 0.
        val six = if (version == 96) bytes(0x61, 1) else bytes(0x61)
        val values = bytes(0x01, 0x11, 0x21, 0x71, 0xfe, 0xff, 0xff, 0xff) + six +
            bytes(0x51, 2, 0, 0x41, 0, 0, 0, 0) + bytes(0x80 or 0x10 or 0x01, 0x2c)
        val expected = listOf(
            HbcLiteral.Null, HbcLiteral.Bool(true), HbcLiteral.Bool(false), HbcLiteral.Integer(-2),
            if (version == 96) HbcLiteral.Text(1) else HbcLiteral.Undefined, HbcLiteral.Text(2), HbcLiteral.Text(0),
        ) + List(300) { HbcLiteral.Bool(true) }
        val found = read(version, array(version, 307), values = values, padding = 100)
        assertEquals(listOf(HbcConstant.ArrayOf(expected)), found)
    }

    @Test
    fun `no more than the count is decoded`() = each { version ->
        // A run of three of which two are wanted; what follows would be bad.
        val values = bytes(0x53, 0, 0, 1, 0, 0xff, 0xff)
        assertEquals(
            listOf(HbcConstant.ArrayOf(listOf(HbcLiteral.Text(0), HbcLiteral.Text(1)))),
            read(version, array(version, 2), values = values),
        )
    }

    @Test
    fun `a bad offset, a cut buffer and a bad string index are errors of that instruction only`() = each { version ->
        val values = bytes(0x01, 0x51, 0xff, 0xff, 0x32, 0, 0)
        val found = read(
            version,
            array(version, 1, offset = 99),
            array(version, 1, offset = 4),
            array(version, 1, offset = 1),
            array(version, 2, offset = 7),
            array(version, 1),
            values = values,
        )
        assertEquals(
            listOf(
                bad(HbcLiteralError.BAD_OFFSET),
                bad(HbcLiteralError.CUT),
                bad(HbcLiteralError.BAD_STRING),
                bad(HbcLiteralError.CUT),
                HbcConstant.ArrayOf(listOf(HbcLiteral.Null)),
            ),
            found,
        )
        // The second byte of a long tag, and a run that stops short of the count.
        assertEquals(listOf(bad(HbcLiteralError.CUT)), read(version, array(version, 1), values = bytes(0x81)))
        assertEquals(listOf(bad(HbcLiteralError.CUT)), read(version, array(version, 2), values = bytes(0x01)))
    }

    @Test
    fun `a good literal after many huge ones still reads`() = each { version ->
        // Two bytes stand for 4095 nulls, and every instruction asks for them again.
        val values = bytes(0x8f, 0xff, 0x01)
        val code = Array(50) { array(version, 4095) } + array(version, 1, offset = 2)
        val found = read(version, *code, values = values)
        assertTrue(found.all { it is HbcConstant.ArrayOf })
        assertEquals(HbcConstant.ArrayOf(listOf(HbcLiteral.Null)), found.last())
    }

    @Test
    fun `a run of no literal is an error`() = each { version ->
        val found = read(version, array(version, 1), values = bytes(0x00, 0x01))
        assertEquals(listOf(bad(HbcLiteralError.EMPTY_RUN)), found)
        assertEquals(listOf(bad(HbcLiteralError.EMPTY_RUN)), read(version, array(version, 1), values = bytes(0x80, 0, 0x01)))
    }

    @Test
    fun `keys are strings and numbers, and in 99 private names`() = each { version ->
        val values = bytes(0x02)
        val shapes = listOf(0 to 2)
        val instruction = objectAt(version, count = 2)
        fun keys(vararg buffer: Int) =
            read(version, instruction, values = values, keys = bytes(*buffer), shapes = shapes).single()

        val nulls = listOf(HbcLiteral.Null, HbcLiteral.Null)
        assertEquals(
            HbcConstant.ObjectOf(listOf(HbcLiteral.Text(1), HbcLiteral.Integer(5)), nulls),
            keys(0x51, 1, 0, 0x71, 5, 0, 0, 0),
        )
        val private = HbcConstant.ObjectOf(listOf(HbcLiteral.PrivateName, HbcLiteral.PrivateName), nulls)
        assertEquals(if (version == 99) private else bad(HbcLiteralError.BAD_KEY), keys(0x02))
        assertEquals(bad(HbcLiteralError.BAD_KEY), keys(0x12))
        assertEquals(bad(HbcLiteralError.CUT), keys(0x51, 1, 0))
    }

    @Test
    fun `a shape past the end of the table and a huge shape are refused`() {
        for (version in listOf(98, 99)) {
            val keys = bytes(0x51, 1, 0)
            val values = bytes(0x01)
            val shapes = listOf(0 to 1, 50 to 1, 0 to -1, 0 to 65_536, 0 to 65_535)
            val found = read(
                version,
                objectAt(version, shape = 5),
                objectAt(version, shape = -1),
                objectAt(version, shape = 1),
                objectAt(version, shape = 2),
                objectAt(version, shape = 0),
                objectAt(version, shape = 3),
                objectAt(version, shape = 4),
                keys = keys,
                values = values,
                shapes = shapes,
            )
            assertEquals(bad(HbcLiteralError.BAD_SHAPE), found[0])
            assertEquals(bad(HbcLiteralError.BAD_SHAPE), found[1])
            assertEquals(bad(HbcLiteralError.BAD_OFFSET), found[2])
            // 4,294,967,295 properties, one more than the most, and the most in a buffer of one.
            assertEquals(bad(HbcLiteralError.LIMIT), found[3])
            assertEquals(bad(HbcLiteralError.LIMIT), found[5])
            assertEquals(bad(HbcLiteralError.CUT), found[6])
            assertEquals(HbcConstant.ObjectOf(listOf(HbcLiteral.Text(1)), listOf(HbcLiteral.Null)), found[4])
        }
    }

    @Test
    fun `an instruction without a literal has none`() = each { version ->
        assertNull(read(version, HbcAssembler(version).ins("Mov", 0, 0)).single())
    }

    // Frame sizes and handlers.

    @Test
    fun `the frame size comes from the small and from the large header`() = each { version ->
        val asm = HbcAssembler(version)
        val image = asm.image(Fn(registers = 100), Fn(large = true, registers = 70_000))
        assertEquals(listOf(100, 70_000), HbcFile.read(image.build()).functions.map { it.registers })
    }

    @Test
    fun `handlers are given per function, in table order, and none for a function with an error`() = each { version ->
        val asm = HbcAssembler(version)
        val code = asm.ins("Mov", 0, 0) + asm.ins("Ret", 0)
        val large = version != 96
        val inner = listOf(Triple(0, 3, 3), Triple(0, 5, 0))
        val image = asm.image(
            Fn(code = code, handlers = inner, large = large),
            Fn(code = code, at = 0, handlers = listOf(Triple(3, 5, 3)), large = large),
            Fn(code = code, at = 0, handlers = listOf(Triple(0, 3, 4)), large = large),
            Fn(code = code, at = 0),
        )
        val result = HbcCode.read(HbcFile.read(image.build())) { _, _ -> }
        assertEquals(
            listOf(listOf(HbcHandler(0, 3, 3), HbcHandler(0, 5, 0)), listOf(HbcHandler(3, 5, 3)), emptyList(), emptyList()),
            result.handlers,
        )
        assertEquals(HbcCodeError.BAD_TARGET, result.errors[2])
    }
}
