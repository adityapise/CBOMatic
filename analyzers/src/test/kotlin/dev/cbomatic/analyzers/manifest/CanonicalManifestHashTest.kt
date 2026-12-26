package dev.cbomatic.analyzers.manifest

import dev.cbomatic.analyzers.manifest.ManifestTestSupport.aab
import dev.cbomatic.analyzers.manifest.ManifestTestSupport.apk
import dev.cbomatic.analyzers.manifest.ManifestTestSupport.run
import dev.cbomatic.fixtures.android.AppSpec
import dev.cbomatic.fixtures.android.MapArtifactView
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals

class CanonicalManifestHashTest {
    private fun hash(view: MapArtifactView) = run(view).set.baseFacts!!.canonicalHash

    @Test
    fun `attribute order does not change the hash`() {
        assertEquals(hash(aab()), hash(aab(reverse = true)))
    }

    @Test
    fun `APK, AAB and shortened paths give the same hash`() {
        val h = hash(apk())
        assertEquals(h, hash(aab()))
        assertEquals(h, hash(apk(AppSpec(apkNscPaths = listOf("res/a1.xml", "res/B5.xml")))))
        assertEquals(64, h.length)
    }

    @Test
    fun `element order and unrelated attributes do not change the hash`() {
        val base = run(apk()).set.baseFacts!!.model
        assertEquals(CanonicalManifestHash.of(base), CanonicalManifestHash.of(base.copy(components = base.components.reversed(), permissions = base.permissions.reversed())))
        assertEquals(hash(apk()), hash(apk(AppSpec(versionCode = 43, label = "Other", debuggable = true))))
    }

    @Test
    fun `components, permissions and the NSC reference change the hash`() {
        val h = hash(apk())
        assertNotEquals(h, hash(apk(AppSpec(permissions = listOf("android.permission.INTERNET")))))
        assertNotEquals(h, hash(apk(AppSpec(services = emptyList()))))
        assertNotEquals(h, hash(apk(AppSpec(receivers = listOf("Boot2")))))
        assertNotEquals(h, hash(apk(AppSpec(nsc = emptyList(), apkNscPaths = emptyList()))))
    }

    @Test
    fun `the canonical lines are documented`() {
        assertEquals(
            listOf(
                "component|activity|com.example.bank.MainActivity|true",
                "component|activity|com.example.bank.SettingsActivity|true",
                "component|receiver|com.example.bank.BootReceiver|false",
                "component|service|com.example.sync.SyncService|true",
                "nsc|@xml/network_security_config",
                "permission|android.permission.CAMERA",
                "permission|android.permission.INTERNET",
            ),
            CanonicalManifestHash.lines(run(apk()).set.baseFacts!!.model),
        )
    }
}
