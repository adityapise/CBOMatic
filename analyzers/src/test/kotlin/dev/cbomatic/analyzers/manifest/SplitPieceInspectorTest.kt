package dev.cbomatic.analyzers.manifest

import dev.cbomatic.api.Hashing
import dev.cbomatic.api.SplitPieceInspector
import dev.cbomatic.fixtures.CertBuilder
import dev.cbomatic.fixtures.SigningBlockBuilder
import dev.cbomatic.fixtures.ZipBuilder
import dev.cbomatic.fixtures.android.AppSpec
import dev.cbomatic.fixtures.android.AxmlBuilder
import dev.cbomatic.fixtures.android.FakeContext.Companion.DEFAULT_LIMITS
import dev.cbomatic.fixtures.android.MapArtifactView
import java.util.ServiceLoader
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** §4.6 installed split set: what the engine's ingest check reads from each piece. */
class SplitPieceInspectorTest {
    private val inspector = AndroidSplitPieceInspector()
    private val rsa by lazy { CertBuilder.rsa() }
    private val cert by lazy { CertBuilder.selfSigned(rsa) }

    private fun signed(zip: ZipBuilder): ByteArray {
        val signer = SigningBlockBuilder.signer(listOf(cert), rsa.public.encoded, listOf(SigningBlockBuilder.RSA_PKCS1_SHA256), null, null, emptyList())
        return SigningBlockBuilder.insert(zip.build(), SigningBlockBuilder.block(listOf(SigningBlockBuilder.V2 to SigningBlockBuilder.schemeValue(listOf(signer)))))
    }

    @Test
    fun `the engine finds the inspector through ServiceLoader`() {
        assertTrue(ServiceLoader.load(SplitPieceInspector::class.java).any { it is AndroidSplitPieceInspector })
    }

    @Test
    fun `a Play base APK - package, versionCode, required split types, meta-data and signer`() {
        val apk = signed(AxmlBuilder.apk(AppSpec(requiredSplitTypes = "base__density,base__abi", playSplitsRequired = true)).zip)
        val id = inspector.inspect(MapArtifactView.apk(apk), DEFAULT_LIMITS)!!
        assertEquals("com.example.bank" to 42L, id.packageName to id.versionCode)
        assertNull(id.split)
        assertEquals(listOf("base__abi", "base__density"), id.requiredSplitTypes)
        assertEquals(true, id.playSplitsRequired)
        assertEquals(listOf(Hashing.sha256Hex(cert)), id.signerCertSha256)
    }

    @Test
    fun `a config split - split name and the type it provides`() {
        val apk = signed(AxmlBuilder.apk(AppSpec(split = "config.arm64_v8a", splitTypes = "base__abi")).zip)
        val id = inspector.inspect(MapArtifactView.apk(apk), DEFAULT_LIMITS)!!
        assertEquals("config.arm64_v8a", id.split)
        assertEquals(listOf("base__abi"), id.splitTypes)
        assertEquals(emptyList(), id.requiredSplitTypes)
    }

    @Test
    fun `unsigned gives no certificates and a broken manifest gives null`() {
        assertEquals(emptyList(), inspector.inspect(MapArtifactView.apk(AxmlBuilder.apk(AppSpec()).zip.build()), DEFAULT_LIMITS)!!.signerCertSha256)
        val broken = ZipBuilder().add("AndroidManifest.xml", byteArrayOf(3, 0, 8, 0, 1, 2, 3)).build()
        assertNull(inspector.inspect(MapArtifactView.apk(broken), DEFAULT_LIMITS))
        assertNull(inspector.inspect(MapArtifactView.apk(ZipBuilder().add("classes.dex", byteArrayOf(1)).build()), DEFAULT_LIMITS))
    }
}
