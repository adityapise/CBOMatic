package dev.cbomatic.analyzers.manifest

import dev.cbomatic.analyzers.manifest.ManifestTestSupport.aab
import dev.cbomatic.analyzers.manifest.ManifestTestSupport.apk
import dev.cbomatic.analyzers.manifest.ManifestTestSupport.run
import dev.cbomatic.api.BudgetKind
import dev.cbomatic.fixtures.android.AppSpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class AabManifestTest {
    private val specs = listOf(
        AppSpec(),
        AppSpec(debuggable = true, usesCleartextTraffic = null, permissions = emptyList()),
        AppSpec(isSplitRequired = true, minSdk = 28, targetSdk = 35, versionCode = 7_000_001),
    )

    @Test
    fun `the APK and the AAB of the same app give identical ManifestModel values`() {
        for (spec in specs) {
            val a = run(apk(spec)).set.baseFacts!!
            val b = run(aab(spec)).set.baseFacts!!
            assertEquals(a.model, b.model, spec.toString())
        }
    }

    @Test
    fun `the base module is base-slash and the NSC resolves through resources_pb`() {
        val r = run(aab())
        assertEquals("base/", r.set.base)
        assertEquals("base/manifest/AndroidManifest.xml", r.set.baseFacts!!.manifestEntry)
        val nsc = r.set.baseFacts!!.resources!!.resolveXml(r.set.baseFacts!!.model.networkSecurityConfig!!)
        assertEquals(listOf("" to "res/xml/network_security_config.xml", "v24" to "res/xml-v24/network_security_config.xml"), nsc.map { it.qualifiers to it.path })
        assertEquals(listOf("false", "true"), nsc.map { (it.xml.child("base-config")!!.attributes.single().value as AttrValue.Bool).value.toString() })
    }

    @Test
    fun `protobuf messages are counted through checkpoint`() {
        val r = run(aab())
        assertTrue((r.ctx.used[BudgetKind.PB_MESSAGES] ?: 0) > 10)
    }

    @Test
    fun `an AAB is never a single-split APK even with isSplitRequired`() {
        assertEquals(emptyList(), run(aab(AppSpec(isSplitRequired = true))).result.warnings)
    }
}
