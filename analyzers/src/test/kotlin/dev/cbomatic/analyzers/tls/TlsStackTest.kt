package dev.cbomatic.analyzers.tls

import dev.cbomatic.analyzers.native.FingerprintHit
import dev.cbomatic.analyzers.tls.TlsTestSupport.dexFacts
import dev.cbomatic.analyzers.tls.TlsTestSupport.manifests
import dev.cbomatic.analyzers.tls.TlsTestSupport.model
import dev.cbomatic.analyzers.tls.TlsTestSupport.nativeLib
import dev.cbomatic.analyzers.tls.TlsTestSupport.run
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.Location
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.ProtocolConfigFound
import dev.cbomatic.api.Usage
import dev.cbomatic.analyzers.dex.sinks.SinkRules
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** §5.3 TLS stack table: platform, bundled Conscrypt, bundled native libraries, Dart. */
class TlsStackTest {
    private fun dexCall(name: String?, versions: List<String>? = null) = ProtocolConfigFound(
        Location("classes.dex", "Lcom/example/Net;->init()V", 4), OwnerHint.CodePackage("com.example.Net"), Usage.CALLED, Confidence.HIGH, "dex",
        versions, name, null, null, SinkRules.TLS_STACK, null, null, emptyList(),
    )

    private fun protos(r: TlsTestSupport.Run) = r.result.findings.filterIsInstance<ProtocolConfigFound>()

    @Test
    fun `DEX javax_net_ssl calls are emitted with the platform stack when no provider is installed`() {
        val r = run(manifests(model(nsc = null), null), listOf(dexFacts(tls = listOf(dexCall("TLSv1.2"), dexCall(null, listOf("TLSv1.2", "TLSv1.3"))))))
        val dex = protos(r).filter { it.analyzer == "dex" }
        assertEquals(listOf("platform", "platform"), dex.map { it.stack })
        assertTrue(dex.all { it.platformRange == null }, "explicit names or versions carry no platform range")
        assertTrue(protos(r).none { it.stack == SinkRules.TLS_STACK })
    }

    @Test
    fun `Conscrypt installed in any DEX file - bundled conscrypt stack with the Maven version`() {
        val dex = listOf(dexFacts(tls = listOf(dexCall("TLS"))), dexFacts(httpClients = emptySet(), conscrypt = true, classes = setOf("org.conscrypt.Conscrypt")))
        val meta = mapOf("META-INF/maven/org.conscrypt/conscrypt-android/pom.properties" to "version=2.5.2\n".toByteArray())
        val r = run(manifests(model(nsc = null), null), dex, files = meta)
        assertEquals("bundled:conscrypt@2.5.2", protos(r).single { it.analyzer == "dex" }.stack)
        assertEquals("bundled:conscrypt@2.5.2", r.ctx.fact(TlsAnalyzer.TLS_FACTS)?.stacks?.javaStack)
    }

    @Test
    fun `OkHttp Conscrypt platform class counts only together with Conscrypt itself`() {
        val okOnly = TlsStacks.resolve(listOf(dexFacts(classes = setOf("okhttp3.internal.platform.ConscryptPlatform"))), emptyList(), emptyList(), emptyList(), null)
        val both = TlsStacks.resolve(
            listOf(dexFacts(classes = setOf("okhttp3.internal.platform.ConscryptPlatform", "org.conscrypt.Conscrypt"))), emptyList(), emptyList(), emptyList(), null,
        )
        assertEquals("platform", okOnly.javaStack)
        assertEquals("bundled:conscrypt@unknown", both.javaStack)
    }

    /** Calibration point 5 (FIX04): Briar, Element and the demo bank carry OkHttp's call, not Conscrypt. */
    @Test
    fun `a Conscrypt newProvider call without Conscrypt in the app is the platform stack`() {
        val okhttpOnly = dexFacts(conscrypt = true, classes = setOf("okhttp3.internal.platform.ConscryptPlatform", "okhttp3.OkHttpClient"))
        assertEquals("platform", TlsStacks.resolve(listOf(okhttpOnly), emptyList(), emptyList(), emptyList(), null).javaStack)
        val jni = TlsStacks.resolve(
            listOf(okhttpOnly), listOf(nativeLib("lib/arm64-v8a/libconscrypt_jni.so", null)), emptyList(), emptyList(), null, listOf("libconscrypt_jni.so"),
        )
        assertEquals("bundled:conscrypt@unknown", jni.javaStack, "its JNI library counts as Conscrypt being present")
        val renamed = dexFacts(conscrypt = true, classes = setOf("org.conscrypt.NativeCrypto"))
        assertEquals("bundled:conscrypt@unknown", TlsStacks.resolve(listOf(renamed), emptyList(), emptyList(), emptyList(), null).javaStack)
    }

    @Test
    fun `bundled native TLS libraries - one finding per ABI copy, most specific fingerprint wins, own stacks excluded`() {
        val native = listOf(
            nativeLib("lib/arm64-v8a/libssl.so", null, FingerprintHit("openssl", "1.1.1w")),
            nativeLib("lib/armeabi-v7a/libssl.so", null, FingerprintHit("openssl", "1.1.1w")),
            nativeLib("lib/arm64-v8a/libboring.so", null, FingerprintHit("boringssl", null), FingerprintHit("openssl", "1.1.1")),
            nativeLib("lib/arm64-v8a/libcronet.120.0.6099.0.so", null, FingerprintHit("boringssl", null), FingerprintHit("cronet", "120.0.6099.0")),
            nativeLib("lib/arm64-v8a/libconscrypt_jni.so", null, FingerprintHit("boringssl", null)),
            nativeLib("lib/arm64-v8a/libsqlcipher.so", null, FingerprintHit("sqlcipher", null)),
        )
        val r = run(manifests(model(nsc = null), null), native = native)
        val bundled = protos(r).filter { it.stack.startsWith("bundled:") }
        assertEquals(
            listOf("bundled:boringssl@unknown", "bundled:cronet@120.0.6099.0", "bundled:openssl@1.1.1w", "bundled:openssl@1.1.1w"),
            bundled.map { it.stack }.sorted(),
        )
        assertEquals(setOf("lib/arm64-v8a/libssl.so", "lib/armeabi-v7a/libssl.so"), bundled.filter { it.stack.startsWith("bundled:openssl") }.map { it.loc.file }.toSet())
        assertTrue(bundled.all { it.usage == Usage.CAPABILITY && it.versions == null && it.platformRange == null && it.appliesToStack == null })
    }

    @Test
    fun `Flutter engine - dart stack, NSC scope note, libflutter not counted as bundled BoringSSL`() {
        val native = listOf(nativeLib("lib/arm64-v8a/libflutter.so", "flutter-engine", FingerprintHit("boringssl", null)), nativeLib("lib/arm64-v8a/libapp.so", "flutter-dart"))
        val r = run(manifests(model(nsc = null), null), native = native)
        assertEquals(listOf("dart"), protos(r).filter { it.analyzer == "tls" && it.stack != "platform" }.map { it.stack })
        val note = r.result.coverageSignals.single()
        assertEquals(TlsAnalyzer.NSC_SCOPE, note.code)
        assertEquals(TlsAnalyzer.NSC_SCOPE_NOTE, note.detail)
        assertNull(note.affects)
    }

    @Test
    fun `NET for Android assemblies - NSC scope note`() {
        val stacks = TlsStacks.resolve(emptyList(), emptyList(), listOf(EntryRef("", "assemblies/assemblies.blob", 1, 1, 0, 0)), emptyList(), null)
        assertTrue(stacks.dotnet)
    }
}
