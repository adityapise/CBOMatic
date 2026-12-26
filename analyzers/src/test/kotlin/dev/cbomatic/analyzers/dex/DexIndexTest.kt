package dev.cbomatic.analyzers.dex

import dev.cbomatic.fixtures.android.DexBuilder
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DexIndexTest {
    private val tm = "Ljavax/net/ssl/X509TrustManager;"

    private val index = DexIndexer.build(
        DexBuilder.dex(
            DexBuilder.cls("Lcom/bank/net/BaseTrust;", interfaces = listOf(tm)),
            DexBuilder.cls("Lcom/bank/net/Pinning\$1;", superName = "Lcom/bank/net/BaseTrust;"),
            DexBuilder.cls("Lcom/bank/net/Pinning\$2;", superName = "Lcom/bank/net/Pinning\$1;"),
            DexBuilder.cls("Lcom/bank/net/TrustIface;", interfaces = listOf(tm)),
            DexBuilder.cls("Lcom/bank/net/ViaIface;", interfaces = listOf("Lcom/bank/net/TrustIface;")),
            DexBuilder.cls("Lcom/bank/Other;"),
            DexBuilder.cls("Lcom/bank/Strings;", body = "const-string v0, \"https://api.bank.example\"\nreturn-void"),
        ),
        "classes.dex",
    )

    @Test
    fun `an anonymous class implementing X509TrustManager through an intermediate class is found`() {
        assertTrue(index.isSubtypeOf("Lcom/bank/net/Pinning\$1;", tm))
        assertTrue(index.isSubtypeOf("Lcom/bank/net/Pinning\$2;", tm), "two levels down")
        assertTrue(index.isSubtypeOf("Lcom/bank/net/ViaIface;", tm), "through an interface")
        assertFalse(index.isSubtypeOf("Lcom/bank/Other;", tm))
        assertEquals(
            listOf("Lcom/bank/net/BaseTrust;", "Lcom/bank/net/Pinning\$1;", "Lcom/bank/net/Pinning\$2;", "Lcom/bank/net/TrustIface;", "Lcom/bank/net/ViaIface;"),
            index.subtypesOf(tm),
        )
        assertEquals(listOf("Lcom/bank/net/Pinning\$1;", "Lcom/bank/net/BaseTrust;", "Ljava/lang/Object;"), index.superclassChain("Lcom/bank/net/Pinning\$2;"))
    }

    @Test
    fun `string pool, classes and counts`() {
        assertTrue("https://api.bank.example" in index.strings)
        assertEquals(7, index.classes.size)
        assertEquals(7, index.methodCount)
        assertTrue(index.codeBytes > 0)
        assertEquals(1, index.sections)
        assertEquals(39, index.version)
    }

    @Test
    fun `041 with the old 0x70 header (smali's API 35 output) is DEX-MALFORMED, not a crash`() {
        val b = DexBuilder.dex(DexBuilder.cls("Lx;"), apiLevel = 35)
        assertEquals(41, DexIndexer.version(b))
        assertEquals(listOf(0), DexIndexer.sectionOffsets(b))
        assertEquals(DexIndexer.MALFORMED, assertFailsWith<DexMalformedException> { DexIndexer.build(b, "classes.dex") }.code)
    }
}
