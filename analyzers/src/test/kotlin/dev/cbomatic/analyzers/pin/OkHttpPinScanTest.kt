package dev.cbomatic.analyzers.pin

import dev.cbomatic.analyzers.material.ElfMaterial
import dev.cbomatic.analyzers.material.JsMaterial
import dev.cbomatic.analyzers.material.MaterialTestSupport.scanApk
import dev.cbomatic.analyzers.material.MaterialTestSupport.scanDex
import dev.cbomatic.analyzers.material.MaterialTestSupport.scanNative
import dev.cbomatic.api.CaRole
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.PinFound
import dev.cbomatic.api.Usage
import dev.cbomatic.fixtures.ElfBuilder
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** §5.3 Pins (P11b): OkHttp pin strings in DEX (with host pairing), JS bundles with escapes and ELF read-only data. */
class OkHttpPinScanTest {
    private val pinA = "A".repeat(42) + "Q="
    private val pinB = "B".repeat(42) + "g="
    private val pinSha1 = "C".repeat(26) + "w="

    private fun builder(owner: String, method: String) = """
        .class public Lcom/bank/net/Pins;
        .super Ljava/lang/Object;
        .method public static m()V
            .registers 6
            new-instance v0, $owner
            invoke-direct {v0}, $owner-><init>()V
            const-string v1, "*.bank.example.com"
            const/4 v2, 0x2
            new-array v2, v2, [Ljava/lang/String;
            const/4 v3, 0x0
            const-string v4, "sha256/$pinA"
            aput-object v4, v2, v3
            const/4 v3, 0x1
            const-string v4, "sha256/$pinB"
            aput-object v4, v2, v3
            invoke-virtual {v0, v1, v2}, $owner->$method(Ljava/lang/String;[Ljava/lang/String;)$owner
            const-string v1, "**.api.example.org"
            const/4 v2, 0x1
            new-array v2, v2, [Ljava/lang/String;
            const/4 v3, 0x0
            const-string v4, "sha1/$pinSha1"
            aput-object v4, v2, v3
            invoke-virtual {v0, v1, v2}, $owner->$method(Ljava/lang/String;[Ljava/lang/String;)$owner
            return-void
        .end method
    """

    private val constantHolder = """
        .class public Lcom/bank/Consts;
        .super Ljava/lang/Object;
        .field public static final BACKUP:Ljava/lang/String; = "sha256/${"D".repeat(42)}A="
    """

    @Test
    fun `DEX pins are paired with the host pattern before them, one pin set per host`() {
        val pins = scanDex(builder("Lokhttp3/CertificatePinner\$Builder;", "add")).findings.filterIsInstance<PinFound>()
        val byHost = pins.groupBy { it.hosts.single() }
        assertEquals(setOf("*.bank.example.com", "**.api.example.org"), byHost.keys)
        assertEquals(listOf(pinA, pinB), byHost.getValue("*.bank.example.com").map { it.base64 }.sorted())
        assertEquals(listOf("sha1" to pinSha1), byHost.getValue("**.api.example.org").map { it.alg to it.base64 })
        assertEquals(listOf(2, 2, 1), pins.sortedBy { it.base64 }.map { it.pinSetSize })
        assertTrue(pins.all { it.source == OkHttpPins.SOURCE && it.confidence == Confidence.HIGH && it.usage == Usage.CONFIG })
        assertTrue(pins.all { it.loc.file == "classes.dex" && it.loc.symbol == "Lcom/bank/net/Pins;->m()V" && it.loc.offset != null })
        assertEquals(2, pins.map { it.pinSetId }.distinct().size)
    }

    @Test
    fun `a renamed OkHttp builder still gives HIGH pins`() {
        val pins = scanDex(builder("La/b/c;", "a")).findings.filterIsInstance<PinFound>()
        assertEquals(3, pins.size)
        assertTrue(pins.all { it.confidence == Confidence.HIGH })
    }

    @Test
    fun `a pin that is only in the DEX string pool is MEDIUM without hosts`() {
        val pins = scanDex(constantHolder).findings.filterIsInstance<PinFound>()
        val p = pins.single()
        assertEquals("D".repeat(42) + "A=", p.base64)
        assertTrue(p.hosts.isEmpty())
        assertNull(p.loc.symbol)
        assertEquals(Confidence.MEDIUM, p.confidence)
        assertEquals("okhttp:classes.dex", p.pinSetId)
    }

    @Test
    fun `every DEX pin carries its pin-db lookup`() {
        val pins = scanDex(builder("Lokhttp3/CertificatePinner\$Builder;", "add"), constantHolder).findings.filterIsInstance<PinFound>()
        assertEquals(4, pins.size)
        assertTrue(pins.all { it.pinDb?.match == null && it.pinDb?.text == PinLookup.UNKNOWN_TEXT })
    }

    @Test
    fun `a host-shaped file name far after an inlined pin is not its host (FIX04 demo bank)`() {
        val inlined = """
            .class public Lcom/bank/Main;
            .super Ljava/lang/Object;
            .method public static m()V
                .registers 3
                const-string v0, "sha256/$pinA"
                const-string v1, "TLS"
                const-string v2, "demo.db"
                return-void
            .end method
            .method public static n()V
                .registers 3
                const-string v0, "sha256/$pinB"
                const-string v1, "after.example.com"
                return-void
            .end method
        """
        val pins = scanDex(inlined).findings.filterIsInstance<PinFound>().associateBy { it.base64 }
        assertTrue(pins.getValue(pinA).hosts.isEmpty())
        assertEquals(listOf("after.example.com"), pins.getValue(pinB).hosts)
    }

    @Test
    fun `host patterns`() {
        listOf("example.com", "*.example.com", "**.api.example.co.in", "a-b.example.org").forEach { assertTrue(OkHttpPins.isHostPattern(it), it) }
        listOf("okhttp3.CertificatePinner", "com.bank.Foo", "example", "*example.com", "***.example.com", "Example.com").forEach {
            assertFalse(OkHttpPins.isHostPattern(it), it)
        }
    }

    @Test
    fun `a pin in a JS bundle with escaped slashes and unicode escapes is found and looked up`() {
        val js = "pins: [\"sha256\\/$pinA\", \"\\u0073ha256\\u002F$pinB\"]"
        val pins = scanApk(mapOf("assets/index.android.bundle" to js.toByteArray())).all<PinFound>()
        assertEquals(listOf(pinA, pinB), pins.map { it.base64 }.sorted())
        assertTrue(pins.all { it.source == JsMaterial.SOURCE_JS && it.pinDb?.text == PinLookup.UNKNOWN_TEXT })
    }

    @Test
    fun `a known public CA pin in ELF read-only data is matched`() {
        val elf = ElfBuilder().rodata("hello", "sha256/$WE1_SHA256", "world").build()
        val p = scanNative(mapOf("lib/arm64-v8a/libapp.so" to elf)).all<PinFound>().single()
        assertEquals(ElfMaterial.SOURCE, p.source)
        assertTrue(p.loc.offset!! > 0)
        val m = assertNotNull(p.pinDb?.match)
        assertEquals("WE1", m.label)
        assertEquals(CaRole.INTERMEDIATE, m.caRole)
        assertEquals("P-256", m.curve)
    }

    companion object {
        /** SPKI SHA-256 of Google Trust Services WE1 (ECDSA P-256 intermediate), in the bundled CCADB snapshot. */
        const val WE1_SHA256: String = "kIdp6NNEd8wsugYyyIYFsi1ylMCED3hZbSR8ZFsa/A4="
    }
}
