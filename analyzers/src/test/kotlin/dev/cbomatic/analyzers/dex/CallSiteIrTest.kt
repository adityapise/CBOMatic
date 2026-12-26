package dev.cbomatic.analyzers.dex

import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.Location
import dev.cbomatic.fixtures.android.DexBuilder
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class CallSiteIrTest {
    private val body = """
        const-string v0, "AES/GCM/NoPadding"
        invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
        move-result-object v1
        const/4 v2, 0x1
        invoke-virtual {v1, v2, v3}, Ljavax/crypto/Cipher;->init(ILjava/security/Key;)V
        invoke-static/range {v0 .. v1}, Lcom/x/U;->f(Ljava/lang/String;Ljava/lang/Object;)V
        const/4 v2, 0x2
        new-array v3, v2, [B
        fill-array-data v3, :arr
        return-void
        :arr
        .array-data 1
            0x1t 0x2t
        .end array-data
    """

    private val index = DexIndexer.build(DexBuilder.dex(DexBuilder.cls("Lcom/bank/Crypto;", body = body)), "base/dex/classes.dex")
    private val symbol = "Lcom/bank/Crypto;->m()V"

    @Test
    fun `every invoke becomes a CallSite with owner, name, descriptor, location, registers and object links`() {
        assertEquals(
            listOf(
                CallSite("Ljavax/crypto/Cipher;", "getInstance", "(Ljava/lang/String;)Ljavax/crypto/Cipher;", listOf(ArgValue.Const("AES/GCM/NoPadding")),
                    Location("base/dex/classes.dex", symbol, 2), InvokeKind.STATIC, listOf(0), 1, listOf(null), listOf(null)),
                CallSite("Ljavax/crypto/Cipher;", "init", "(ILjava/security/Key;)V", listOf(ArgValue.Runtime, ArgValue.Const("1"), ArgValue.Runtime),
                    Location("base/dex/classes.dex", symbol, 7), InvokeKind.VIRTUAL, listOf(1, 2, 3), 4, listOf(1, null, null), listOf(null, null, null)),
                CallSite("Lcom/x/U;", "f", "(Ljava/lang/String;Ljava/lang/Object;)V", listOf(ArgValue.Const("AES/GCM/NoPadding"), ArgValue.Runtime),
                    Location("base/dex/classes.dex", symbol, 10), InvokeKind.STATIC, listOf(0, 1), 5, listOf(null, 1), listOf(null, null)),
            ),
            index.callSites,
        )
    }

    @Test
    fun `fill-array-data payloads are kept with their method and offset`() {
        val a = index.arrays.single()
        assertEquals(Triple(symbol, 1, listOf(1L, 2L)), Triple(a.methodSymbol, a.elementWidth, a.values))
    }

    @Test
    fun `the instruction budget is checked inside the instruction loop`() {
        val counts = mutableListOf<Long>()
        DexIndexer.build(DexBuilder.dex(DexBuilder.cls("La;", body = body)), "classes.dex") { counts += it }
        assertEquals(11L, index.instructionCount)
        // 11 instructions, then the constant-tracking steps of the one sink method (P07) count too.
        assertTrue(counts.sum() > index.instructionCount)
    }
}
