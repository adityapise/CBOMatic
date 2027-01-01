package dev.cbomatic.api

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class InputKindPlatformTest {
    private val apps = listOf(InputKind.APK, InputKind.APKS, InputKind.AAB, InputKind.SPLIT_SET)
    private val libraries = listOf(InputKind.AAR, InputKind.JAR)

    @Test
    fun `every built-in kind is Android, libraries are not apps`() {
        assertEquals(setOf(Platform.ANDROID), (apps + libraries).map { it.platform }.toSet())
        assertEquals(apps, (apps + libraries).filter { it.isAndroidApp })
    }

    @Test
    fun `an unknown kind has no platform and is no Android app`() {
        val other = InputKind("xap")
        assertEquals(false, other.isAndroidApp)
        assertEquals("no platform is defined for input kind 'xap'", assertFailsWith<IllegalStateException> { other.platform }.message)
    }

    @Test
    fun `an IPA is iOS, neither an Android app nor a library, and has no APK containers`() {
        assertEquals(Platform("ios"), InputKind.IPA.platform)
        assertEquals(Platform.IOS, InputKind.IPA.platform)
        assertEquals(listOf(false, false, false), listOf(InputKind.IPA.isAndroidApp, InputKind.IPA.isLibrary, InputKind.IPA.hasApkContainers))
    }
}
