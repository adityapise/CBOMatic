package dev.cbomatic.analyzers.dex

import dev.cbomatic.fixtures.android.DexBuilder
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.test.Test
import kotlin.test.assertEquals

/** Hostile call sites must be refused before dexlib2 builds their item lists ([CallSiteGuard]). */
class CallSiteGuardTest {
    private val lambda = "invoke-custom {}, call_site_0(\"run\", ()Ljava/lang/Runnable;, ()V, " +
        "invoke-static@Lcom/bank/T;->m()V, ()V)@Ljava/lang/invoke/LambdaMetafactory;->metafactory(" +
        "Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;Ljava/lang/invoke/MethodType;" +
        "Ljava/lang/invoke/MethodHandle;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/CallSite;"

    /** A DEX with [uses] instructions that name one `LambdaMetafactory` call site (six items). */
    private fun dex(uses: Int) = DexBuilder.dex(DexBuilder.cls("Lcom/bank/T;", body = "$lambda\n".repeat(uses) + "return-void"))

    /**
     * [bytes] with its call site moved to a new array at the end of the file: [count] items, the first ones those of the
     * old site and the rest [filler] (a whole `encoded_value`).
     */
    private fun moved(bytes: ByteArray, count: Int, vararg filler: Int): ByteArray {
        val le = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val map = le.getInt(0x34)
        val entry = (0 until le.getInt(map)).map { map + 4 + it * 12 }.first { le.getShort(it).toInt() == 0x0007 } // call_site_id_item
        val id = le.getInt(entry + 8)
        val old = le.getInt(id)
        var end = old + 1
        repeat(bytes[old].toInt()) { end += 1 + if (bytes[end].toInt() and 0x1f >= 0x1e) 0 else ((bytes[end].toInt() and 0xff) ushr 5) + 1 }
        val out = java.io.ByteArrayOutputStream()
        out.write(bytes)
        var n = count
        do {
            out.write(if (n > 0x7f) n and 0x7f or 0x80 else n)
            n = n ushr 7
        } while (n != 0)
        out.write(bytes, old + 1, end - old - 1)
        repeat(count - bytes[old]) { filler.forEach(out::write) }
        return out.toByteArray().also {
            val buffer = ByteBuffer.wrap(it).order(ByteOrder.LITTLE_ENDIAN)
            buffer.putInt(id, bytes.size)
            buffer.putInt(0x20, it.size) // file_size
        }
    }

    /** The call site names read; a refused site makes the whole file `DEX-MALFORMED`. */
    private fun names(bytes: ByteArray): List<String> = try {
        DexIndexer.build(bytes, "classes.dex").callSites.map { it.methodName }.distinct()
    } catch (e: DexMalformedException) {
        listOf(e.code)
    }

    @Test
    fun `a site of millions of items is refused before it is read`() {
        assertEquals(listOf(DexIndexer.MALFORMED), names(moved(dex(uses = 200), 4_000_000, 0x1f)))
    }

    @Test
    fun `up to 260 items are read`() {
        assertEquals(listOf("run"), names(moved(dex(1), 260, 0x1f)))
        assertEquals(listOf(DexIndexer.MALFORMED), names(moved(dex(1), 261, 0x1f)))
    }

    @Test
    fun `a nested array, an annotation, an unknown type and a cut value are refused`() {
        assertEquals(listOf(DexIndexer.MALFORMED), names(moved(dex(1), 7, 0x1c, 0x00))) // array of no values
        assertEquals(listOf(DexIndexer.MALFORMED), names(moved(dex(1), 7, 0x1d, 0x00, 0x00))) // annotation
        assertEquals(listOf(DexIndexer.MALFORMED), names(moved(dex(1), 7, 0x01, 0x00)))
        assertEquals(listOf(DexIndexer.MALFORMED), names(moved(dex(1), 7, 0xe6))) // a long whose 8 bytes are not there
    }
}
