package dev.cbomatic.fixtures

import dev.cbomatic.analyzers.hermes.HbcOpcodes
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest

/**
 * A Hermes 96 file of about 0.6 MB that asks for very much memory: [functions] functions, each of which makes an array
 * of [ELEMENTS] numbers from one shared buffer and puts it on the global object, nowhere else, so that its content is
 * kept. Every array is a list of its own.
 */
public object HbcBomb {
    private const val ELEMENTS = 65_535
    private const val RUN = 4_095

    public fun keptArrays(functions: Int = 1_500): ByteArray {
        val opcodes = HbcOpcodes.of(96).associateBy { it.name }
        fun ins(name: String, vararg operands: Long): ByteArray {
            val opcode = opcodes.getValue(name)
            val out = ByteBuffer.allocate(opcode.length).order(ByteOrder.LITTLE_ENDIAN).put(opcode.number.toByte())
            opcode.operands.forEachIndexed { i, operand -> for (b in 0 until operand.type.size) out.put((operands[i] shr (8 * b)).toByte()) }
            return out.array()
        }
        val end = ins("Ret", 0)
        val make = ins("NewArrayWithBufferLong", 0, 0, ELEMENTS.toLong(), 0) + ins("GetGlobalObject", 1) + ins("PutById", 1, 0, 0, 1) + ins("Ret", 1)
        val bodies = listOf(end) + List(functions) { make }

        // Runs of doubles: a tag of two bytes (long run, type 3), then 8 bytes for each.
        val runs = generateSequence(ELEMENTS) { it - RUN }.takeWhile { it > 0 }.map { minOf(it, RUN) }.toList()
        val buffer = ByteBuffer.allocate(runs.sumOf { 2 + 8 * it })
        for (run in runs) {
            buffer.put((0x80 or 0x30 or (run shr 8)).toByte()).put(run.toByte())
            buffer.position(buffer.position() + 8 * run)
        }

        val names = listOf("global", "x")
        val stringTable = 128 + 16 * bodies.size
        val storage = stringTable + 4 * names.size
        val bufferAt = align(storage + names.sumOf { it.length })
        val code = align(bufferAt + buffer.capacity())
        val debug = align(code + bodies.sumOf { it.size })
        val out = ByteBuffer.allocate(debug + 16 + 20).order(ByteOrder.LITTLE_ENDIAN)
        out.putLong(0, 0x1F1903C103BC1FC6L).putInt(8, 96)
        out.putInt(32, out.capacity()).putInt(40, bodies.size).putInt(52, names.size).putInt(60, names.sumOf { it.length })
        out.putInt(80, buffer.capacity()).putInt(104, debug)
        var at = 0
        names.forEachIndexed { i, name ->
            out.putInt(stringTable + 4 * i, (at shl 1) or (name.length shl 24))
            name.forEachIndexed { j, c -> out.put(storage + at + j, c.code.toByte()) }
            at += name.length
        }
        out.put(bufferAt, buffer.array())
        var next = code
        bodies.forEachIndexed { i, body ->
            val header = 128 + 16 * i
            out.putInt(header, next or (1 shl 25)).putInt(header + 4, body.size).putInt(header + 8, 2 shl 25)
            out.put(next, body)
            next += body.size
        }
        val bytes = out.array()
        MessageDigest.getInstance("SHA-1").apply { update(bytes, 0, bytes.size - 20) }.digest().copyInto(bytes, bytes.size - 20)
        return bytes
    }

    private fun align(n: Int) = (n + 3) and 3.inv()
}
