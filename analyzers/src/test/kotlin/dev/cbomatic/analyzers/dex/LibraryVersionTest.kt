package dev.cbomatic.analyzers.dex

import dev.cbomatic.analyzers.dex.DexTestSupport.runAll
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.LibraryFound
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.engine.knowledge.KnowledgeLoader
import dev.cbomatic.fixtures.android.DexBuilder
import dev.cbomatic.fixtures.android.FakeContext
import dev.cbomatic.fixtures.android.MapArtifactView
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** §5.8 library versions: Maven metadata in META-INF and knowledge version constants (seeds from the bundled files). */
class LibraryVersionTest {
    private val knowledge = KnowledgeLoader.bundled()

    private fun libs(kind: InputKind, files: Map<String, Map<String, ByteArray>>): Map<String, List<LibraryFound>> =
        runAll(MapArtifactView(kind, files)) { FakeContext(knowledge = knowledge) }.mapValues { (_, r) -> r.result.findings.filterIsInstance<LibraryFound>() }

    private val classes = "classes.dex" to DexBuilder.dex(DexBuilder.cls("Lcom/example/app/Main;"))

    @Test
    fun `pom properties and AndroidX version files give versions in their own unit`() {
        val r = libs(
            InputKind.APK,
            mapOf(
                "" to mapOf(
                    classes,
                    "META-INF/maven/org.bouncycastle/bcprov-jdk18on/pom.properties" to "#Generated\nartifactId=bcprov-jdk18on\nversion=1.80\n".toByteArray(),
                    "META-INF/androidx.security_security-crypto.version" to "1.1.0-alpha06\n".toByteArray(),
                    "META-INF/com.unknown_lib.version" to "9.9\n".toByteArray(),
                ),
            ),
        )
        assertEquals(listOf(DexAnalyzer.META_UNIT, "classes.dex"), r.keys.toList())
        val meta = r.getValue(DexAnalyzer.META_UNIT).associate { it.name to (it.version to it.markers) }
        assertEquals(
            mapOf(
                "androidx-security-crypto" to ("1.1.0-alpha06" to listOf("version-file:androidx.security_security-crypto")),
                "bouncy-castle" to ("1.80" to listOf("pom:org.bouncycastle/bcprov-jdk18on")),
            ),
            meta,
        )
        assertEquals(listOf("LIB-DEPRECATED"), r.getValue(DexAnalyzer.META_UNIT).single { it.name == "androidx-security-crypto" }.notes)
    }

    @Test
    fun `AAB modules keep metadata under root`() {
        val r = libs(InputKind.AAB, mapOf("base/" to mapOf("dex/classes.dex" to classes.second, "root/META-INF/maven/org.conscrypt/conscrypt-android/pom.properties" to "version=2.5.3".toByteArray())))
        assertEquals("conscrypt" to "2.5.3", r.getValue(DexAnalyzer.META_UNIT).single().let { it.name to it.version })
    }

    @Test
    fun `a version that is not plain text is ignored`() {
        val r = libs(InputKind.APK, mapOf("" to mapOf(classes, "META-INF/maven/org.bouncycastle/bcprov/pom.properties" to "version=<script>1</script>".toByteArray())))
        assertTrue(r.getValue(DexAnalyzer.META_UNIT).isEmpty())
    }

    @Test
    fun `a knowledge version constant gives the library version`() {
        val okhttp = """
            .class public final Lokhttp3/OkHttp;
            .super Ljava/lang/Object;
            .field public static final VERSION:Ljava/lang/String; = "4.12.0"
        """.trimIndent()
        val f = libs(InputKind.APK, mapOf("" to mapOf("classes.dex" to DexBuilder.dex(okhttp)))).getValue("classes.dex").single { it.name == "okhttp" }
        assertEquals(Triple("4.12.0", OwnerHint.CodePackage("okhttp3"), listOf("package:okhttp3.")), Triple(f.version, f.componentHint, f.markers))
    }

    @Test
    fun `no META-INF metadata, no extra unit`() {
        assertEquals(listOf("classes.dex"), libs(InputKind.APK, mapOf("" to mapOf(classes))).keys.toList())
    }
}
