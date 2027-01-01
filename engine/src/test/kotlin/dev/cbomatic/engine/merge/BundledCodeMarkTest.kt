package dev.cbomatic.engine.merge

import dev.cbomatic.api.AssetType
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.Location
import dev.cbomatic.api.PrivateKeyFound
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.Usage
import dev.cbomatic.engine.attribute.Attributor
import dev.cbomatic.engine.attribute.LibraryOwners
import dev.cbomatic.engine.attribute.ownerHint
import dev.cbomatic.engine.policy.Fx
import dev.cbomatic.engine.policy.Fx.cert
import dev.cbomatic.engine.policy.Fx.lib
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** C12: a key or certificate that sits only in bundled code is marked; every doubt leaves it unmarked. */
class BundledCodeMarkTest {
    private fun key(hint: String, file: String = hint.takeIf { '/' in it } ?: "classes.dex", offset: Long = 4, usage: Usage = Usage.CONFIG) =
        PrivateKeyFound(Location(file, null, offset), ownerHint(hint), usage, Confidence.HIGH, "material", "RSA", 2048, "c".repeat(64))

    private val okhttp = lib("okhttp", "okhttp3")

    private fun keyOf(vararg findings: RawFinding) = Fx.merge(findings.toList()).assets.single { it.type == AssetType.KEY }

    @Test
    fun `private key in a known library is marked`() = assertTrue(keyOf(key("okhttp3.internal.X"), okhttp).storedOnlyInLibraryOrNativeFiles)

    @Test
    fun `private key in an unknown native library is marked`() = assertTrue(keyOf(key("lib/arm64-v8a/libfoo.so")).storedOnlyInLibraryOrNativeFiles)

    @Test
    fun `compiled app code is never bundled code, also inside a split`() {
        assertFalse(keyOf(key("lib/arm64-v8a/libapp.so")).storedOnlyInLibraryOrNativeFiles)
        assertFalse(keyOf(key("lib/arm64-v8a/libil2cpp.so", "split_config.arm64_v8a.apk!/lib/arm64-v8a/libil2cpp.so")).storedOnlyInLibraryOrNativeFiles)
        // A .NET assembly store holds the app's own assemblies.
        assertFalse(keyOf(key("lib/arm64-v8a/libassembly-store.so")).storedOnlyInLibraryOrNativeFiles)
    }

    @Test
    fun `in app and library, or unattributed, is not marked`() {
        assertFalse(keyOf(key("okhttp3.internal.X"), key("com.example.app.Vault", offset = 9), okhttp).storedOnlyInLibraryOrNativeFiles)
        assertFalse(keyOf(key("zz.q")).storedOnlyInLibraryOrNativeFiles)
    }

    @Test
    fun `an app class next to a renamed provider or native binding is not marked`() {
        // R8 moved a `BC` provider to `a.b`, so its subtree is `a`; a native-method match says `o`.
        assertFalse(keyOf(key("a.q"), lib("bouncycastle", "a")).storedOnlyInLibraryOrNativeFiles)
        assertFalse(keyOf(key("o.x"), lib("conscrypt", "o")).storedOnlyInLibraryOrNativeFiles)
        // One doubtful place is enough, also beside a certain one.
        assertFalse(keyOf(key("okhttp3.internal.X"), key("a.q", offset = 9), okhttp, lib("bouncycastle", "a")).storedOnlyInLibraryOrNativeFiles)
    }

    @Test
    fun `a place that is called is not only stored`() =
        assertFalse(keyOf(key("okhttp3.internal.X", usage = Usage.CALLED), okhttp).storedOnlyInLibraryOrNativeFiles)

    @Test
    fun `occurrences beyond the cap still decide`() {
        val findings = listOf(key("okhttp3.internal.X", offset = 1), key("com.example.app.Vault", offset = 9), okhttp)
        val a = Fx.merge(findings, maxOccurrences = 1).assets.single { it.type == AssetType.KEY }
        assertEquals(1, a.occurrencesOmitted)
        assertFalse(a.storedOnlyInLibraryOrNativeFiles)
    }

    @Test
    fun `a certificate and its public key in a library are marked, algorithms are not`() {
        val der = Fx.certificate(Fx.rsaKeySpki(2048))
        val r = Fx.merge(listOf(cert(der, hint = "okhttp3.internal.Certs", file = "classes.dex"), okhttp))
        assertTrue(r.assets.single { it.type == AssetType.CERTIFICATE }.storedOnlyInLibraryOrNativeFiles)
        assertTrue(r.assets.single { it.type == AssetType.KEY }.storedOnlyInLibraryOrNativeFiles)
        assertTrue(r.assets.filter { it.type == AssetType.ALGORITHM }.none { it.storedOnlyInLibraryOrNativeFiles })
    }

    @Test
    fun `in a scanned library its own code and native files are not a bundled library, its jars are`() {
        fun marked(vararg findings: RawFinding): Boolean {
            val owners = LibraryOwners("pay-sdk", "1.0", emptyMap())
            val attribution = Attributor(Fx.knowledge).attribute(findings.toList(), emptyList(), Fx.product.copy(appPackages = emptyList()), Fx.options(), owners)
            val options = MergeOptions(1000, Fx.defaults.cronetPqDefaultFromChromium, compiledAppCode = Fx.compiledAppCode, allPlacesSeen = true)
            return Merger(Fx.normaliser, options).merge(attribution, null, Fx.subject.copy(scannedLibrary = true))
                .assets.single { it.type == AssetType.KEY }.storedOnlyInLibraryOrNativeFiles
        }
        assertFalse(marked(key("com.paysdk.Keys")))
        assertFalse(marked(key("jni/arm64-v8a/libpay.so")))
        assertTrue(marked(key("com.other.Keys", "libs/other.jar!/com/other/Keys.class")))
    }
}
