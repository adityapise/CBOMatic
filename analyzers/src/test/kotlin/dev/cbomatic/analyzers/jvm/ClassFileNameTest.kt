package dev.cbomatic.analyzers.jvm

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class ClassFileNameTest {
    /** A class file up to `this_class`; [entries] write the pool, slot 1 onwards. */
    private fun bytes(count: Int, thisClass: Int, entries: DataOutputStream.() -> Unit): ByteArray {
        val out = ByteArrayOutputStream()
        DataOutputStream(out).apply {
            writeInt(0xCAFEBABE.toInt())
            writeInt(65)
            writeShort(count)
            entries()
            writeShort(0x21)
            writeShort(thisClass)
            repeat(5) { writeShort(0) } // super class; no interfaces, fields, methods, attributes
        }
        return out.toByteArray()
    }

    private fun DataOutputStream.utf8(s: String) {
        writeByte(1)
        writeUTF(s)
    }

    private fun DataOutputStream.classAt(index: Int) {
        writeByte(7)
        writeShort(index)
    }

    private fun named(name: String) = bytes(3, 2) { utf8(name); classAt(1) }

    @Test
    fun `reads the name behind long and double entries`() {
        val b = bytes(7, 6) {
            writeByte(5); writeLong(1) // slots 1 and 2
            writeByte(6); writeDouble(1.0) // slots 3 and 4
            utf8("com/bank/Café\$1")
            classAt(5)
        }
        assertEquals("com/bank/Café\$1", ClassFileName.read(b))
    }

    @Test
    fun `refuses names that are no binary class names`() {
        for (name in listOf("", "/A", "a//B", "a/", "a.b.C", "a;", "[I")) assertNull(ClassFileName.read(named(name)), name)
    }

    @Test
    fun `refuses a length that runs past the end`() {
        /** `A` with one method whose attribute [name] has [length] and then [body]. */
        fun method(name: String, length: Int, vararg body: Int) = named("A").let { it.copyOf(it.size - 6) } + ByteArray(2) +
            byteArrayOf(0, 1, 0, 1, 0, 1, 0, 2, 0, 1) + byteArrayOf(0, 1) +
            java.nio.ByteBuffer.allocate(4).putInt(length).array() + body.map { it.toByte() }.toByteArray() + ByteArray(2)
        assertEquals("A", ClassFileName.read(method("A", 0)))
        assertNull(ClassFileName.read(method("A", 100)), "attribute length")
        assertNull(ClassFileName.read(method("A", -1)), "unsigned length")
    }

    @Test
    fun `refuses damaged pools`() {
        assertEquals("A", ClassFileName.read(named("A")))
        assertNull(ClassFileName.read(named("A").also { it[0] = 0 }), "magic")
        assertNull(ClassFileName.read(bytes(0, 0) {}), "empty pool")
        assertNull(ClassFileName.read(bytes(0xffff, 2) { utf8("A"); classAt(1) }), "count past the end")
        assertNull(ClassFileName.read(bytes(3, 9) { utf8("A"); classAt(1) }), "this_class out of range")
        assertNull(ClassFileName.read(bytes(3, 1) { utf8("A"); classAt(1) }), "this_class is no class entry")
        assertNull(ClassFileName.read(bytes(3, 2) { utf8("A"); classAt(2) }), "name is no UTF-8 entry")
        assertNull(ClassFileName.read(bytes(3, 2) { writeByte(2); writeInt(0); classAt(1) }), "unknown tag")
        assertNull(ClassFileName.read(bytes(3, 2) { writeByte(1); writeShort(0xffff) }), "length past the end")
        assertNull(ClassFileName.read(bytes(3, 2) { writeByte(1); writeShort(1); writeByte(0x80); classAt(1) }), "bad UTF-8")
        val whole = named("com/bank/A")
        for (n in 0 until whole.size) assertNull(ClassFileName.read(whole.copyOf(n)), "cut at $n")
    }
}
