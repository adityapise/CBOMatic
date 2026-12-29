package dev.cbomatic.analyzers.hermes

/** One literal of a buffer. */
public sealed interface HbcLiteral {
    public data object Null : HbcLiteral

    public data object Undefined : HbcLiteral

    /** A key of 99 only. */
    public data object PrivateName : HbcLiteral

    public data class Bool(val value: Boolean) : HbcLiteral

    public data class Integer(val value: Int) : HbcLiteral

    public data class Real(val value: Double) : HbcLiteral

    /** [string] indexes [HbcFile.strings]. */
    public data class Text(val string: Int) : HbcLiteral
}

/** Why the literal of an instruction could not be read. */
public enum class HbcLiteralError {
    /** The offset lies behind the buffer. */
    BAD_OFFSET,

    /** The buffer ends before the count is reached. */
    CUT,
    BAD_STRING,

    /** A value that cannot be a key, in the key buffer. */
    BAD_KEY,

    /** A shape number past the end of the shape table. */
    BAD_SHAPE,

    /** More than 65,535 literals, the most an array instruction can ask for. */
    LIMIT,

    /**
     * A tag that stands for no literal where one is needed. The compiler writes such a tag only for an empty list, which
     * no instruction reads from.
     */
    EMPTY_RUN,
}

/** What an instruction builds from the buffers. */
public sealed interface HbcConstant {
    public data class ArrayOf(val elements: List<HbcLiteral>) : HbcConstant

    /** [keys] and [values] have the same size, in property order. */
    public data class ObjectOf(val keys: List<HbcLiteral>, val values: List<HbcLiteral>) : HbcConstant

    public data class Bad(val error: HbcLiteralError) : HbcConstant
}

/** Where a shape of 98 and 99 starts in the key buffer, and how many properties it has. */
internal data class HbcShape(val keyOffset: Long, val count: Long)

/**
 * The array and object literals of a [HbcFile], decoded when an instruction is asked for; nothing is kept. The formats
 * are those of `SerializedLiteralGenerator.h`, `SerializedLiteralParser*.h` and `ShapeTableEntry.h` in facebook/hermes
 * (MIT).
 *
 * The bytes come from strangers. Every offset, count and string index is checked, and no more than the requested count,
 * at most 65,535, is decoded. Every tag read for an instruction gives a literal, so its work never exceeds its count.
 */
public class HbcLiterals(private val file: HbcFile) {
    private val bytes = file.bytes
    private val old = file.version == 96

    private class Bad(val error: HbcLiteralError) : Exception(error.name, null, false, false)

    private fun fail(error: HbcLiteralError): Nothing = throw Bad(error)

    /** How many literals the last call of [of] decoded, also when it failed. */
    internal var decoded: Int = 0
        private set

    /** The literal that [instruction], of this file, builds; null if it builds none. */
    public fun of(instruction: HbcInstruction): HbcConstant? {
        val name = instruction.opcode.name
        decoded = 0
        return try {
            when {
                name.startsWith("NewArrayWithBuffer") -> HbcConstant.ArrayOf(
                    decode(HbcSection.LITERAL_VALUES, instruction.operand(3), instruction.operand(2), keys = false),
                )
                !name.contains("ObjectWithBuffer") -> null
                old -> objectOf(instruction.operand(3), instruction.operand(4), instruction.operand(2))
                else -> {
                    // The forms with a parent have it before the shape.
                    val first = if (name.startsWith("NewObjectWithBufferAndParent") || name.startsWith("NewTyped")) 2 else 1
                    val index = instruction.operand(first)
                    if (index >= shapeCount()) fail(HbcLiteralError.BAD_SHAPE)
                    val shape = shape(index.toInt())
                    objectOf(shape.keyOffset, instruction.operand(first + 1), shape.count)
                }
            }
        } catch (bad: Bad) {
            HbcConstant.Bad(bad.error)
        }
    }

    private fun objectOf(keyOffset: Long, valueOffset: Long, count: Long): HbcConstant {
        if (count > MAX_COUNT) fail(HbcLiteralError.LIMIT)
        val keys = decode(HbcSection.OBJECT_KEYS, keyOffset, count, keys = true)
        val buffer = if (old) HbcSection.OBJECT_VALUES else HbcSection.LITERAL_VALUES
        return HbcConstant.ObjectOf(keys, decode(buffer, valueOffset, count, keys = false))
    }

    /** 0 in 96, which has no shape table. */
    internal fun shapeCount(): Int = (file.sections[HbcSection.OBJECT_SHAPES]?.size ?: 0) / 8

    /** [index] is below [shapeCount]. */
    internal fun shape(index: Int): HbcShape {
        val at = file.sections.getValue(HbcSection.OBJECT_SHAPES).offset + 8 * index
        return HbcShape(number(at, 4), number(at + 4, 4))
    }

    /** All of one buffer, as the dump of `hermesc` lists it; null if it is bad or more than the file allows. */
    internal fun buffer(section: HbcSection): List<HbcLiteral>? = try {
        decode(section, 0, null, keys = section == HbcSection.OBJECT_KEYS)
    } catch (_: Bad) {
        null
    }

    /** [count] literals from byte [offset] of [section]; all of them up to its end if [count] is null. */
    private fun decode(section: HbcSection, offset: Long, count: Long?, keys: Boolean): List<HbcLiteral> {
        val range = file.sections.getValue(section)
        if (offset > range.size) fail(HbcLiteralError.BAD_OFFSET)
        var at = range.offset + offset.toInt()
        val end = range.offset + range.size
        val out = ArrayList<HbcLiteral>()
        while (if (count == null) at < end else out.size < count) {
            if (at >= end) fail(HbcLiteralError.CUT)
            val tag = bytes[at++].toInt() and 0xff
            var length = tag and 0x0f
            if (tag and 0x80 != 0) {
                if (at >= end) fail(HbcLiteralError.CUT)
                length = (length shl 8) or (bytes[at++].toInt() and 0xff)
            }
            // The walk over a whole buffer passes the tags of empty lists.
            if (length == 0 && count != null) fail(HbcLiteralError.EMPTY_RUN)
            val take = if (count == null) length else minOf(length.toLong(), count - out.size).toInt()
            val type = tag shr 4 and 7
            val width = when (type) {
                DOUBLE -> 8
                LONG_STRING, INTEGER -> 4
                SHORT_STRING -> 2
                BYTE_STRING_OR_UNDEFINED -> if (old) 1 else 0
                else -> 0
            }
            if (take * width > end - at) fail(HbcLiteralError.CUT)
            repeat(take) {
                decoded++
                out += literal(type, at, width, keys)
                at += width
            }
        }
        return out
    }

    private fun literal(type: Int, at: Int, width: Int, keys: Boolean): HbcLiteral {
        val string = type == LONG_STRING || type == SHORT_STRING || type == BYTE_STRING_OR_UNDEFINED && old
        if (string) {
            val index = number(at, width)
            if (index >= file.strings.size) fail(HbcLiteralError.BAD_STRING)
            return HbcLiteral.Text(index.toInt())
        }
        if (type == DOUBLE) return HbcLiteral.Real(Double.fromBits(number(at, 8)))
        if (type == INTEGER) return HbcLiteral.Integer(number(at, 4).toInt())
        if (keys) {
            if (type == NULL && file.version == 99) return HbcLiteral.PrivateName
            fail(HbcLiteralError.BAD_KEY)
        }
        return when (type) {
            NULL -> HbcLiteral.Null
            TRUE -> HbcLiteral.Bool(true)
            FALSE -> HbcLiteral.Bool(false)
            else -> HbcLiteral.Undefined
        }
    }

    private fun number(at: Int, width: Int): Long {
        var value = 0L
        for (i in 0 until width) value = value or ((bytes[at + i].toLong() and 0xff) shl (8 * i))
        return value
    }

    private companion object {
        const val MAX_COUNT = 65_535
        const val NULL = 0
        const val TRUE = 1
        const val FALSE = 2
        const val DOUBLE = 3
        const val LONG_STRING = 4
        const val SHORT_STRING = 5
        const val BYTE_STRING_OR_UNDEFINED = 6
        const val INTEGER = 7
    }
}
