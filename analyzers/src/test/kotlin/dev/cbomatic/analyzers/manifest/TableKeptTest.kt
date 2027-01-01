package dev.cbomatic.analyzers.manifest

import dev.cbomatic.analyzers.manifest.ManifestTestSupport.aab
import dev.cbomatic.analyzers.manifest.ManifestTestSupport.apk
import dev.cbomatic.analyzers.manifest.ManifestTestSupport.run
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.InputKind
import dev.cbomatic.fixtures.android.AppSpec
import dev.cbomatic.fixtures.android.AxmlBuilder
import dev.cbomatic.fixtures.android.MapArtifactView
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/** C21: a refused resource table costs only what needs the table. */
class TableKeptTest {
    private fun assertKept(sound: ManifestModel, got: ManifestFacts) {
        assertNull(got.resources)
        assertEquals(
            listOf(sound.packageName, sound.minSdk, sound.targetSdk, sound.permissions, sound.components),
            listOf(got.model.packageName, got.model.minSdk, got.model.targetSdk, got.model.permissions, got.model.components),
        )
    }

    @Test
    fun `APK - a refused table keeps the manifest and is still named`() {
        val built = AxmlBuilder.apk(AppSpec())
        val sound = assertNotNull(run(apk()).set.baseFacts).model
        val files = MapArtifactView.unzip(built.zip.build()) + ("resources.arsc" to built.arsc.copyOf().also { it[11] = 0x7f })
        val r = run(MapArtifactView(InputKind.APK, mapOf("" to files)))
        val d = r.result.diagnostics.single()
        assertEquals(Triple("MANIFEST-MALFORMED", DiagnosticStatus.FAILED, listOf("resources.arsc")), Triple(d.code, d.status, d.affectedFiles))
        assertKept(sound, assertNotNull(r.set.byContainer[""]))
        assertEquals(sound.packageName, r.result.product?.appId)
    }

    @Test
    fun `AAB - a refused table keeps the manifest and is still named`() {
        val view = aab()
        val files = view.containers.associateWith { c -> view.entries().filter { it.container == c }.associate { it.path to view.bytes(it, Long.MAX_VALUE) } }.toMutableMap()
        val sound = assertNotNull(run(view).set.baseFacts).model
        val table = files.getValue("base/").getValue("resources.pb")
        files["base/"] = files.getValue("base/") + ("resources.pb" to table.copyOf(table.size - 3))
        val r = run(MapArtifactView(InputKind.AAB, files))
        val d = r.result.diagnostics.single()
        assertEquals(Triple("MANIFEST-MALFORMED", DiagnosticStatus.FAILED, listOf("base/resources.pb")), Triple(d.code, d.status, d.affectedFiles))
        assertKept(sound, assertNotNull(r.set.byContainer["base/"]))
    }

    @Test
    fun `a refused manifest stays refused`() {
        val built = AxmlBuilder.apk(AppSpec())
        val files = MapArtifactView.unzip(built.zip.build()) + ("AndroidManifest.xml" to built.manifest.copyOf(40))
        assertEquals(emptyMap(), run(MapArtifactView(InputKind.APK, mapOf("" to files))).set.byContainer)
    }
}
