package dev.cbomatic.analyzers.manifest

import dev.cbomatic.analyzers.manifest.ManifestTestSupport.apk
import dev.cbomatic.analyzers.manifest.ManifestTestSupport.run
import dev.cbomatic.api.CodeMeanings
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.fixtures.android.AppSpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ApkManifestTest {
    @Test
    fun `every A_19 field is read from binary AXML and resources_arsc`() {
        val r = run(apk())
        val m = r.set.baseFacts!!.model
        assertEquals("com.example.bank", m.packageName)
        assertEquals(42L to "4.2.0", m.versionCode to m.versionName)
        assertEquals(23 to 34, m.minSdk to m.targetSdk)
        assertEquals(false, m.debuggable)
        assertEquals(false, m.usesCleartextTraffic)
        assertEquals(true, m.hasCode)
        assertEquals("Bank", m.label, "label resolved through the string table")
        assertEquals("@xml/network_security_config", m.networkSecurityConfig.toString())
        assertEquals("com.example.bank.BankApp", m.applicationClass)
        assertEquals(listOf("com.example.bank.MainActivity"), m.launcherActivities)
        assertEquals(
            listOf(
                ManifestComponent(ComponentKind.ACTIVITY, "com.example.bank.MainActivity", true),
                ManifestComponent(ComponentKind.ACTIVITY, "com.example.bank.SettingsActivity", true),
                ManifestComponent(ComponentKind.SERVICE, "com.example.sync.SyncService", true),
                ManifestComponent(ComponentKind.RECEIVER, "com.example.bank.BootReceiver", false),
            ),
            m.components,
        )
        assertEquals(listOf("android.permission.CAMERA", "android.permission.INTERNET"), m.permissions)
        assertNull(m.split)
        assertEquals(false, m.isSplitRequired)
        assertEquals("", r.set.base)
        assertEquals(emptyList(), r.result.warnings)
        assertEquals(emptyList(), r.result.diagnostics)
        val p = r.result.product!!
        assertEquals(Triple("com.example.bank", "Bank", 42L), Triple(p.appId, p.label, p.versionCode))
    }

    @Test
    fun `debuggable gives CBM-W001`() {
        val r = run(apk(AppSpec(debuggable = true)))
        assertEquals(listOf(ManifestAnalyzer.W001), r.result.warnings)
        assertTrue(r.result.product!!.debuggable!!)
    }

    @Test
    fun `a single split APK gives CBM-W004 and a MINIMAL signal`() {
        val config = "configuration split (config.arm64_v8a) scanned without its base APK"
        val cases = listOf(
            AppSpec(split = "config.arm64_v8a") to config,
            AppSpec(split = "pay.config.xxhdpi") to "configuration split (pay.config.xxhdpi) scanned without its base APK",
            AppSpec(split = "pay") to "feature split (pay) scanned without its base APK",
            AppSpec(isSplitRequired = true) to ManifestAnalyzer.BASE_WITHOUT_SPLITS,
        )
        for ((spec, detail) in cases) {
            val r = run(apk(spec))
            val warning = if (spec.split == null) ManifestAnalyzer.W004 else CodeMeanings.line("CBM-W004", detail)
            assertEquals(listOf(warning), r.result.warnings, spec.toString())
            val s = r.result.coverageSignals.single()
            assertEquals(listOf(ManifestAnalyzer.SPLIT_ONLY, CoverageLevel.MINIMAL, listOf("AndroidManifest.xml"), detail), listOf(s.code, s.affects, s.entries, s.detail))
            assertEquals(true, r.result.product!!.isSplit)
        }
        assertTrue("scanned without its base APK" in CodeMeanings.line("CBM-W004", config) && "base split" !in config)
    }

    /** §4.6 (owner, 23 Dec 2026): every Play-installed base.apk declares these, none declares isSplitRequired. */
    @Test
    fun `a base APK with requiredSplitTypes or the Play splits-required meta-data counts as a single split`() {
        val cases = listOf(
            AppSpec(requiredSplitTypes = "base__abi,base__density"),
            AppSpec(playSplitsRequired = true),
            AppSpec(requiredSplitTypes = "base__density, base__abi", splitTypes = "", playSplitsRequired = true),
        )
        for (spec in cases) {
            val r = run(apk(spec))
            assertEquals(listOf(ManifestAnalyzer.W004), r.result.warnings, spec.toString())
            val s = r.result.coverageSignals.single()
            assertEquals(Triple(ManifestAnalyzer.SPLIT_ONLY, CoverageLevel.MINIMAL, ManifestAnalyzer.BASE_WITHOUT_SPLITS), Triple(s.code, s.affects, s.detail))
            val m = r.set.baseFacts!!.model
            assertEquals(spec.requiredSplitTypes?.let { listOf("base__abi", "base__density") }.orEmpty(), m.requiredSplitTypes)
            assertEquals(spec.playSplitsRequired, m.playSplitsRequired)
            assertEquals(false, m.isSplitRequired)
        }
    }

    @Test
    fun `an empty requiredSplitTypes and meta-data false do not count`() {
        val r = run(apk(AppSpec(requiredSplitTypes = "", splitTypes = "base__abi")))
        assertEquals(emptyList(), r.result.warnings)
        assertEquals(listOf("base__abi"), r.set.baseFacts!!.model.splitTypes)
    }

    @Test
    fun `string resources and the value pool are exposed for the material scan`() {
        val t = run(apk()).set.baseFacts!!.resources!!
        assertEquals(listOf("api_key_hint" to "not-a-secret", "app_name" to "Bank"), t.strings().sortedBy { it.first }.toList())
        assertTrue("not-a-secret" in t.poolStrings().toList())
        assertEquals(listOf("network_security_config"), t.xmlResources().map { it.name })
    }
}
