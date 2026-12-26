package dev.cbomatic.analyzers.manifest

import dev.cbomatic.analyzers.manifest.ManifestTestSupport.aab
import dev.cbomatic.analyzers.manifest.ManifestTestSupport.apk
import dev.cbomatic.analyzers.manifest.ManifestTestSupport.run
import dev.cbomatic.fixtures.android.AppSpec
import kotlin.test.Test
import kotlin.test.assertEquals

/** §5.8 `APP` packages in ProductFacts: `.debug` suffix and namespace ≠ applicationId. */
class AppPackagesTest {
    @Test
    fun `debug applicationId with code in another namespace`() {
        val spec = AppSpec(packageName = "com.example.bank.debug", applicationClass = "com.example.core.BankApp", launcher = "com.example.ui.MainActivity")
        val expected = listOf("com.example.bank", "com.example.bank.debug", "com.example.core", "com.example.ui")
        assertEquals(expected, run(apk(spec)).result.product?.appPackages)
        assertEquals(expected, run(aab(spec)).result.product?.appPackages, "both front ends agree")
    }

    @Test
    fun `a flavour suffix on the applicationId makes its parent an app package when the Application class lies under it (TRI01-7)`() {
        val spec = AppSpec(packageName = "com.kunzisoft.keepass.libre", applicationClass = "com.kunzisoft.keepass.app.App", launcher = "com.kunzisoft.keepass.activities.Main")
        val expected = listOf("com.kunzisoft.keepass", "com.kunzisoft.keepass.activities", "com.kunzisoft.keepass.app", "com.kunzisoft.keepass.libre")
        assertEquals(expected, run(apk(spec)).result.product?.appPackages)
        val short = AppSpec(packageName = "com.example.free", applicationClass = "com.example.core.App", launcher = "com.example.ui.Main")
        assertEquals(listOf("com.example.core", "com.example.free", "com.example.ui"), run(apk(short)).result.product?.appPackages, "a two-part parent is too broad")
    }

    @Test
    fun `relative class names resolve into the manifest package`() {
        assertEquals(listOf("com.example.bank"), run(apk(AppSpec())).result.product?.appPackages)
    }
}
