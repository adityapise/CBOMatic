package dev.cbomatic.fixtures

import java.io.ByteArrayOutputStream

/**
 * Hermes-bytecode-shaped files: the 128-byte header (magic, bytecode version 96) followed by string storage without
 * separators, as in `BytecodeFileFormat.h` (M0-11 Table F10-1). They stand in for the A.18 file compiled with Hermes
 * 0.14.0 until that file is checked in.
 */
object HbcBuilder {
    const val MAGIC = "C61FBC03C103191F"
    const val DELTA_MAGIC = "39E043FC3EFCE6E0"
    private const val HEADER_SIZE = 128
    private const val VERSION: Byte = 96

    fun hbc(vararg strings: String, magic: String = MAGIC, utf16: List<String> = emptyList()): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(magic.chunked(2).map { it.toInt(16).toByte() }.toByteArray())
        out.write(byteArrayOf(VERSION, 0, 0, 0))
        out.write(ByteArray(HEADER_SIZE - out.size()))
        strings.forEach { out.write(it.toByteArray(Charsets.US_ASCII)) }
        utf16.forEach { out.write(it.toByteArray(Charsets.UTF_16LE)) }
        out.write(ByteArray(16))
        return out.toByteArray()
    }
}
