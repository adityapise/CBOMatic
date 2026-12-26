package dev.cbomatic.analyzers.manifest

import com.android.aapt.ConfigurationOuterClass.Configuration
import com.reandroid.arsc.chunk.TableBlock
import dev.cbomatic.analyzers.manifest.ManifestTestSupport.aab
import dev.cbomatic.analyzers.manifest.ManifestTestSupport.apk
import dev.cbomatic.analyzers.manifest.ManifestTestSupport.run
import dev.cbomatic.fixtures.android.AppSpec
import dev.cbomatic.fixtures.android.NscConfig
import kotlin.test.Test
import kotlin.test.assertEquals

class ResourceResolutionTest {
    @Test
    fun `the NSC resolves through the table when R8 shortened the paths`() {
        val spec = AppSpec(apkNscPaths = listOf("res/a1.xml", "res/B5.xml"))
        val f = run(apk(spec)).set.baseFacts!!
        val nsc = f.resources!!.resolveXml(f.model.networkSecurityConfig!!)
        assertEquals(listOf("" to "res/a1.xml", "v24" to "res/B5.xml"), nsc.map { it.qualifiers to it.path })
        assertEquals("network-security-config", nsc.first().xml.name)
        assertEquals(listOf(false, true), nsc.map { (it.xml.child("base-config")!!.attributes.single().value as AttrValue.Bool).value })
    }

    @Test
    fun `without a default configuration the fewest qualifiers come first`() {
        val spec = AppSpec(nsc = listOf(NscConfig("night-v24", true), NscConfig("v24", false)), apkNscPaths = listOf("res/n.xml", "res/v.xml"))
        for (view in listOf(apk(spec), aab(spec))) {
            val f = run(view).set.baseFacts!!
            assertEquals(listOf("v24", "night-v24"), f.resources!!.resolveXml(f.model.networkSecurityConfig!!).map { it.qualifiers })
        }
    }

    @Test
    fun `APK and AAB give the same NSC configurations`() {
        val a = run(apk()).set.baseFacts!!
        val b = run(aab()).set.baseFacts!!
        val left = a.resources!!.resolveXml(a.model.networkSecurityConfig!!).map { it.qualifiers to it.xml }
        val right = b.resources!!.resolveXml(b.model.networkSecurityConfig!!).map { it.qualifiers to it.xml }
        assertEquals(left, right)
    }

    @Test
    fun `one qualifier format for ARSCLib and protobuf Configuration`() {
        val cases = listOf(
            "v24" to Configuration.newBuilder().setSdkVersion(24),
            "night-v24" to Configuration.newBuilder().setUiModeNight(Configuration.UiModeNight.UI_MODE_NIGHT_NIGHT).setSdkVersion(24),
            "en-rUS" to Configuration.newBuilder().setLocale("en-US"),
            "xxhdpi" to Configuration.newBuilder().setDensity(480),
            "land" to Configuration.newBuilder().setOrientation(Configuration.Orientation.ORIENTATION_LAND),
            "sw600dp" to Configuration.newBuilder().setSmallestScreenWidthDp(600),
            "television" to Configuration.newBuilder().setUiModeType(Configuration.UiModeType.UI_MODE_TYPE_TELEVISION),
            "ldrtl" to Configuration.newBuilder().setLayoutDirection(Configuration.LayoutDirection.LAYOUT_DIRECTION_RTL),
        )
        val table = TableBlock()
        val pkg = table.newPackage(0x7f, "q")
        for ((q, cfg) in cases) {
            val e = pkg.getOrCreate("-$q", "string", "s")
            e.setValueAsString(q)
            assertEquals(q, Qualifiers.fromArsc(e.resConfig.qualifiers), "ARSCLib $q")
            assertEquals(q, Qualifiers.fromProto(cfg.build()), "protobuf $q")
        }
        assertEquals("", Qualifiers.fromProto(Configuration.getDefaultInstance()))
        assertEquals("b+sr+Latn", Qualifiers.locale("sr-Latn"))
    }
}
