package dev.cbomatic.analyzers.dex

import dev.cbomatic.analyzers.dex.DexTestSupport.apk
import dev.cbomatic.analyzers.dex.DexTestSupport.runAll
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.Knowledge
import dev.cbomatic.api.KnownLibrary
import dev.cbomatic.api.LibraryFound
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.ProductFacts
import dev.cbomatic.api.Usage
import dev.cbomatic.api.VersionHints
import dev.cbomatic.engine.attribute.Attributor
import dev.cbomatic.engine.knowledge.KnowledgeLoader
import dev.cbomatic.fixtures.android.DexBuilder
import dev.cbomatic.fixtures.android.FakeContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** §5.8 structural provider fingerprinting: a Provider subclass passing a constant name marks its package subtree. */
class ProviderSubclassTest {
    private val bc = KnownLibrary(
        name = "bouncy-castle", display = "Bouncy Castle", kind = ComponentKind.LIBRARY, ecosystem = "android",
        packagePrefixes = listOf("org.bouncycastle."), providerNames = listOf("BC"), strings = listOf("BouncyCastle Security Provider v"),
        version = VersionHints(string = "BouncyCastle Security Provider v(\\d+\\.\\d+)"), suppressRuntimeCalls = true,
        provides = listOf("RSA", "AES"), source = "own", licence = "own",
    )

    /** A 3-register `super(name, version, info)` constructor, like the shaded BC stub of zoo fixture 048. */
    private fun provider(cls: String, name: String, version: Double, info: String) = """
        .class public $cls
        .super Ljava/security/Provider;
        .method public constructor <init>()V
            .registers 6
            const-string v0, "$name"
            const-wide v1, 0x${version.toRawBits().toULong().toString(16)}L
            const-string v3, "$info"
            invoke-direct {p0, v0, v1, v2, v3}, Ljava/security/Provider;-><init>(Ljava/lang/String;DLjava/lang/String;)V
            return-void
        .end method
    """.trimIndent()

    private fun libs(dex: ByteArray, knowledge: Knowledge = Knowledge.EMPTY): List<LibraryFound> =
        runAll(apk(mapOf("classes.dex" to dex))) { FakeContext(knowledge = knowledge) }.getValue("classes.dex").result.findings.filterIsInstance<LibraryFound>()

    @Test
    fun `shaded BC with Provider name BC is Bouncy Castle with the version from the info string`() {
        // Version double 1.8 would read "1.8" for BC 1.80; the info string gives "1.80".
        val dex = DexBuilder.dex(provider("Lzoo/shade/bc/BouncyCastleProvider;", "BC", 1.8, "BouncyCastle Security Provider v1.80"))
        val f = libs(dex, Knowledge(listOf(bc), emptyList(), emptyList())).single()
        assertEquals("bouncy-castle" to "1.80", f.name to f.version)
        assertEquals(OwnerHint.CodePackage("zoo.shade.bc") to Usage.CAPABILITY, f.componentHint to f.usage)
        assertEquals(listOf("provider:BC", "string:BouncyCastle Security Provider v"), f.markers)
        assertEquals(listOf("AES", "RSA"), f.provides)
    }

    @Test
    fun `an unknown provider name is a library of that name, versioned from the double`() {
        val dex = DexBuilder.dex(provider("Lcom/vendor/sec/a;", "VendorSec", 2.5, "Vendor provider"))
        val f = libs(dex).single()
        assertEquals(Triple("VendorSec", "2.5", OwnerHint.CodePackage("com.vendor.sec")), Triple(f.name, f.version, f.componentHint))
        assertEquals(listOf("provider:VendorSec"), f.markers)
    }

    @Test
    fun `the String-version constructor is read too`() {
        val cls = """
            .class public Lcom/vendor/p/P;
            .super Ljava/security/Provider;
            .method public constructor <init>()V
                .registers 4
                const-string v0, "P"
                const-string v1, "3.1"
                const-string v2, "info"
                invoke-direct {p0, v0, v1, v2}, Ljava/security/Provider;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V
                return-void
            .end method
        """.trimIndent()
        assertEquals("P" to "3.1", libs(DexBuilder.dex(cls)).single().let { it.name to it.version })
    }

    @Test
    fun `a provider name only known at runtime gives no library`() {
        val cls = """
            .class public Lcom/vendor/r/R;
            .super Ljava/security/Provider;
            .method public constructor <init>(Ljava/lang/String;)V
                .registers 6
                const-wide v1, 0x3ff0000000000000L
                const-string v3, "info"
                invoke-direct {p0, p1, v1, v2, v3}, Ljava/security/Provider;-><init>(Ljava/lang/String;DLjava/lang/String;)V
                return-void
            .end method
        """.trimIndent()
        assertTrue(libs(DexBuilder.dex(cls)).isEmpty())
    }

    @Test
    fun `a subclass of a Provider subclass is not a second structural match`() {
        val base = provider("Lcom/v/base/Base;", "BASE", 1.0, "base")
        val child = """
            .class public Lcom/v/child/Child;
            .super Lcom/v/base/Base;
            .method public constructor <init>()V
                .registers 1
                invoke-direct {p0}, Lcom/v/base/Base;-><init>()V
                return-void
            .end method
        """.trimIndent()
        assertEquals(listOf(OwnerHint.CodePackage("com.v.base")), libs(DexBuilder.dex(base, child)).map { it.componentHint })
    }

    @Test
    fun `end to end - shaded BC stub plus the bundled knowledge, then the attributor suppresses its runtime call sites`() {
        val runtimeCipher = DexBuilder.cls(
            "Lzoo/shade/bc/jcajce/CipherSpi;",
            body = "sget-object v0, Lzoo/shade/bc/jcajce/CipherSpi;->name:Ljava/lang/String;\n${Track.GET_CIPHER}\nreturn-void",
        )
        val appCipher = DexBuilder.cls("Lcom/example/app/Vault;", body = "const-string v0, \"AES/GCM/NoPadding\"\n${Track.GET_CIPHER}\nreturn-void")
        val dex = DexBuilder.dex(provider("Lzoo/shade/bc/BouncyCastleProvider;", "BC", 1.8, "BouncyCastle Security Provider v1.80"), runtimeCipher, appCipher)
        val knowledge = KnowledgeLoader.bundled()
        val result = runAll(apk(mapOf("classes.dex" to dex))) { FakeContext(knowledge = knowledge) }.getValue("classes.dex")
        val product = ProductFacts("com.example.app", null, null, null, null, null, false, false, listOf("com.example.app"))
        val r = Attributor(knowledge).attribute(result.result.findings, result.result.coverageSignals, product, FakeContext().options)
        assertEquals(1, r.suppressedRuntimeCalls)
        assertEquals(listOf("Bouncy Castle" to "1.80"), r.libraries.map { it.display to it.version })
        val app = r.findings.single { it.finding is AlgorithmUse }
        assertEquals(ComponentKind.APP to Usage.CALLED, app.owner.kind to app.finding.usage)
        assertEquals(1, result.facts.single().calledOccurrencesNonLibrary, "only the app call counts")
    }
}

