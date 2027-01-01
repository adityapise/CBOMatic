package dev.cbomatic.engine.attribute

import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.KnownProtector
import dev.cbomatic.api.Location
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.ProtocolConfigFound
import dev.cbomatic.api.Usage
import dev.cbomatic.engine.attribute.Findings.aesGcm
import dev.cbomatic.engine.attribute.Findings.call
import dev.cbomatic.engine.attribute.Findings.lib
import dev.cbomatic.engine.attribute.Findings.run
import kotlin.test.Test
import kotlin.test.assertEquals

/** §5.8 owners. */
class AttributionTest {
    private fun kind(cls: String, subject: List<String> = emptyList()) = run(listOf(call(cls, aesGcm)), subject).findings.single().owner.kind

    @Test
    fun `app call site with a constant inside the app package is CALLED, owner APP`() {
        val r = run(listOf(call("com.example.app.crypto.Vault", aesGcm))).findings.single()
        assertEquals(Usage.CALLED to ComponentKind.APP, r.finding.usage to r.owner.kind)
        assertEquals("com.example.app", r.owner.name)
    }

    @Test
    fun `namespace different from applicationId - the Application class package is APP`() {
        assertEquals(ComponentKind.APP, kind("com.example.core.Keys"))
    }

    @Test
    fun `subject packages are SDK_UNDER_ANALYSIS, before the app and library rules`() {
        assertEquals(ComponentKind.SDK_UNDER_ANALYSIS, kind("com.example.sdk.Crypto", listOf("com.example.sdk")))
        assertEquals(ComponentKind.SDK_UNDER_ANALYSIS, kind("com.example.app.sdk.X", listOf("com.example.app.sdk.")), "inside the app package too")
        assertEquals(ComponentKind.UNATTRIBUTED, kind("com.example.sdkx.Y", listOf("com.example.sdk")), "a package, not a string prefix")
    }

    @Test
    fun `obfuscated class with no match is UNATTRIBUTED`() {
        assertEquals(ComponentKind.UNATTRIBUTED, kind("a.b.c"))
    }

    @Test
    fun `known prefix is LIBRARY with the knowledge display name`() {
        val r = run(listOf(call("okhttp3.internal.tls.X", aesGcm), lib("okhttp", "okhttp3", "4.12.0"))).findings.first()
        assertEquals(Triple(ComponentKind.LIBRARY, "OkHttp", "4.12.0"), Triple(r.owner.kind, r.owner.name, r.owner.version))
    }

    @Test
    fun `longest match wins - a library shaded inside the app package is LIBRARY when found by structure`() {
        val r = run(listOf(call("com.example.app.shaded.bc.X", aesGcm), lib("bouncy-castle", "com.example.app.shaded.bc", markers = listOf("provider:BC"))))
        assertEquals(ComponentKind.LIBRARY to "bouncy-castle", r.findings.first().owner.let { it.kind to it.library })
    }

    /** FIX04 (zoo case 049): §5.8 gives LIBRARY to known prefixes and structural matches, not to a marker string alone. */
    @Test
    fun `a subtree known only from a marker string never makes code LIBRARY`() {
        val tinkUrl = listOf("string:type.googleapis.com/google.crypto.tink.")
        val inApp = run(listOf(call("com.example.app.cases.UsesTink", aesGcm), lib("tink", "com.example.app.cases", markers = tinkUrl)))
        assertEquals(ComponentKind.APP, inApp.findings.first().owner.kind)
        // R8 merged the app's code into a top-level class: obfuscated, no match -> UNATTRIBUTED, the component stays.
        val outside = run(listOf(call("e", aesGcm), lib("tink", "e", markers = tinkUrl)))
        assertEquals(ComponentKind.UNATTRIBUTED, outside.findings.first().owner.kind)
        assertEquals(listOf("tink"), outside.libraries.map { it.name })
    }

    @Test
    fun `DEX outside the ART chain is DYNAMIC_LOAD_CANDIDATE`() {
        val signal = CoverageSignal("DYNAMIC-LOAD", "DEX outside the ART chain", CoverageLevel.REDUCED, listOf("assets/plugin.dex"))
        val r = run(listOf(call("com.example.app.X", aesGcm, file = "assets/plugin.dex")), signals = listOf(signal)).findings.single()
        assertEquals(ComponentKind.DYNAMIC_LOAD_CANDIDATE to "assets/plugin.dex", r.owner.kind to r.owner.name)
        // A loader-call DYNAMIC-LOAD names the calling DEX; it does not make that file dynamic.
        val loader = CoverageSignal("DYNAMIC-LOAD", "DexClassLoader / InMemoryDexClassLoader call sites", CoverageLevel.REDUCED, listOf("classes.dex"))
        val app = run(listOf(call("com.example.app.X", aesGcm)), signals = listOf(loader)).findings.single()
        assertEquals(ComponentKind.APP, app.owner.kind)
    }

    @Test
    fun `manifest configuration belongs to the app`() {
        val nsc = ProtocolConfigFound(Location("AndroidManifest.xml", null, null), OwnerHint.Config("manifest"), Usage.CONFIG, Confidence.HIGH, "manifest", null, null, null, null, "jsse", true, null, emptyList())
        assertEquals(ComponentKind.APP, run(listOf(nsc)).findings.single().owner.kind)
    }

    @Test
    fun `native library paths match knowledge globs, else they are their own NATIVE_LIB`() {
        fun native(path: String) = call("x", ArgValue.Runtime).copy(componentHint = OwnerHint.NativeFile(path))
        val r = run(listOf(native("lib/arm64-v8a/libcronet.130.0.6723.so"), native("lib/arm64-v8a/libfoo.so"))).findings.map { it.owner }
        assertEquals(listOf(ComponentKind.LIBRARY to "Cronet", ComponentKind.NATIVE_LIB to "libfoo.so"), r.map { it.kind to it.name })
    }

    @Test
    fun `a protector class prefix gives PROTECTOR`() {
        val k = Findings.knowledge.copy(protectors = listOf(KnownProtector("demo-shield", classPrefixes = listOf("com.shield."), source = "own", licence = "own")))
        val r = Attributor(k).attribute(listOf(call("com.shield.stub.L", aesGcm)), emptyList(), Findings.product, Findings.options())
        assertEquals(ComponentKind.PROTECTOR to "demo-shield", r.findings.single().owner.let { it.kind to it.name })
    }
}
