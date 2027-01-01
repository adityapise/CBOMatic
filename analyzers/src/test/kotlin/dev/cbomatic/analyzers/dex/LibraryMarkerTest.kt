package dev.cbomatic.analyzers.dex

import dev.cbomatic.analyzers.dex.DexTestSupport.apk
import dev.cbomatic.analyzers.dex.DexTestSupport.runAll
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.Knowledge
import dev.cbomatic.api.KnownLibrary
import dev.cbomatic.api.LibraryFound
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.fixtures.android.DexBuilder
import dev.cbomatic.fixtures.android.FakeContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** §5.1.7 markers that survive renaming: Tink type URLs in string constants, Conscrypt native method names. */
class LibraryMarkerTest {
    private val tink = KnownLibrary(
        name = "tink", display = "Tink", kind = ComponentKind.LIBRARY, ecosystem = "android", packagePrefixes = listOf("com.google.crypto.tink."),
        strings = listOf("type.googleapis.com/google.crypto.tink."), suppressRuntimeCalls = true, source = "own", licence = "own",
    )
    private val conscrypt = KnownLibrary(
        name = "conscrypt", display = "Conscrypt", kind = ComponentKind.LIBRARY, ecosystem = "android", packagePrefixes = listOf("org.conscrypt."),
        nativeMethods = listOf("EVP_CIPHER_CTX_new", "SSL_CTX_new", "EVP_PKEY_new"), suppressRuntimeCalls = true, source = "own", licence = "own",
    )
    private val knowledge = Knowledge(listOf(tink, conscrypt), emptyList(), emptyList())

    private fun keyType(cls: String, url: String) = DexBuilder.cls(cls, body = "const-string v0, \"$url\"\nreturn-void")

    private fun libs(vararg classes: String): List<LibraryFound> =
        runAll(apk(mapOf("classes.dex" to DexBuilder.dex(*classes)))) { FakeContext(knowledge = knowledge) }
            .getValue("classes.dex").result.findings.filterIsInstance<LibraryFound>()

    @Test
    fun `renamed Tink is found by type URLs and its subtree is the common package`() {
        val f = libs(
            keyType("Lcom/bank/shaded/t/aead/K;", "type.googleapis.com/google.crypto.tink.AesGcmKey"),
            keyType("Lcom/bank/shaded/t/mac/H;", "type.googleapis.com/google.crypto.tink.HmacKey"),
            DexBuilder.cls("Lcom/bank/app/Main;"),
        ).single()
        assertEquals(Triple("tink", OwnerHint.CodePackage("com.bank.shaded.t"), listOf("string:type.googleapis.com/google.crypto.tink.")), Triple(f.name, f.componentHint, f.markers))
    }

    @Test
    fun `flattened names with one shared segment keep one subtree per package`() {
        // R8 repackaging: "a.b" and "a.c" share only "a", which may hold app code too.
        val f = libs(keyType("La/b/K;", "type.googleapis.com/google.crypto.tink.AesGcmKey"), keyType("La/c/H;", "type.googleapis.com/google.crypto.tink.HmacKey"))
        assertEquals(listOf(OwnerHint.CodePackage("a.b"), OwnerHint.CodePackage("a.c")), f.map { it.componentHint })
    }

    @Test
    fun `other strings do not count`() {
        assertTrue(libs(keyType("Lcom/x/A;", "type.googleapis.com/google.protobuf.Any")).isEmpty())
    }

    private fun natives(cls: String, vararg names: String) = ".class public $cls\n.super Ljava/lang/Object;\n" +
        names.joinToString("\n") { ".method public static native $it()J\n.end method" }

    @Test
    fun `Conscrypt from two native method names`() {
        val f = libs(natives("Lx/y/NativeCrypto;", "EVP_CIPHER_CTX_new", "SSL_CTX_new", "other")).single()
        assertEquals(Triple("conscrypt", OwnerHint.CodePackage("x.y"), listOf("native:EVP_CIPHER_CTX_new", "native:SSL_CTX_new")), Triple(f.name, f.componentHint, f.markers))
    }

    @Test
    fun `one native name alone is not enough`() {
        assertTrue(libs(natives("Lx/y/N;", "SSL_CTX_new")).isEmpty())
    }

    @Test
    fun `no knowledge, no marker detection`() {
        val runs = runAll(apk(mapOf("classes.dex" to DexBuilder.dex(keyType("La/b/c/K;", "type.googleapis.com/google.crypto.tink.AesGcmKey")))))
        assertTrue(runs.getValue("classes.dex").result.findings.none { it is LibraryFound })
    }
}
