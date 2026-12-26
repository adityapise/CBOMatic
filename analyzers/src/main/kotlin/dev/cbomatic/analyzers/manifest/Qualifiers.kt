package dev.cbomatic.analyzers.manifest

import com.android.aapt.ConfigurationOuterClass.Configuration

/**
 * One qualifier-string format for both front ends (A.19): aapt2 `ConfigDescription` order and spelling, without
 * a leading dash; `""` for the default configuration.
 */
public object Qualifiers {
    /** ARSCLib `ResConfig.getQualifiers()` returns `-v24`; strip the dash. */
    public fun fromArsc(q: String?): String = q.orEmpty().removePrefix("-")

    public fun fromProto(c: Configuration): String {
        val p = mutableListOf<String>()
        if (c.mcc != 0) p += "mcc${c.mcc.toString().padStart(3, '0')}"
        if (c.mnc != 0) p += "mnc${c.mnc.toString().padStart(2, '0')}"
        if (c.locale.isNotEmpty()) p += locale(c.locale)
        when (c.grammaticalGender) {
            Configuration.GrammaticalGender.GRAM_GENDER_NEUTER -> p += "neuter"
            Configuration.GrammaticalGender.GRAM_GENDER_FEMININE -> p += "feminine"
            Configuration.GrammaticalGender.GRAM_GENDER_MASCULINE -> p += "masculine"
            else -> Unit
        }
        when (c.layoutDirection) {
            Configuration.LayoutDirection.LAYOUT_DIRECTION_LTR -> p += "ldltr"
            Configuration.LayoutDirection.LAYOUT_DIRECTION_RTL -> p += "ldrtl"
            else -> Unit
        }
        if (c.smallestScreenWidthDp != 0) p += "sw${c.smallestScreenWidthDp}dp"
        if (c.screenWidthDp != 0) p += "w${c.screenWidthDp}dp"
        if (c.screenHeightDp != 0) p += "h${c.screenHeightDp}dp"
        when (c.screenLayoutSize) {
            Configuration.ScreenLayoutSize.SCREEN_LAYOUT_SIZE_SMALL -> p += "small"
            Configuration.ScreenLayoutSize.SCREEN_LAYOUT_SIZE_NORMAL -> p += "normal"
            Configuration.ScreenLayoutSize.SCREEN_LAYOUT_SIZE_LARGE -> p += "large"
            Configuration.ScreenLayoutSize.SCREEN_LAYOUT_SIZE_XLARGE -> p += "xlarge"
            else -> Unit
        }
        when (c.screenLayoutLong) {
            Configuration.ScreenLayoutLong.SCREEN_LAYOUT_LONG_LONG -> p += "long"
            Configuration.ScreenLayoutLong.SCREEN_LAYOUT_LONG_NOTLONG -> p += "notlong"
            else -> Unit
        }
        when (c.screenRound) {
            Configuration.ScreenRound.SCREEN_ROUND_ROUND -> p += "round"
            Configuration.ScreenRound.SCREEN_ROUND_NOTROUND -> p += "notround"
            else -> Unit
        }
        when (c.wideColorGamut) {
            Configuration.WideColorGamut.WIDE_COLOR_GAMUT_WIDECG -> p += "widecg"
            Configuration.WideColorGamut.WIDE_COLOR_GAMUT_NOWIDECG -> p += "nowidecg"
            else -> Unit
        }
        when (c.hdr) {
            Configuration.Hdr.HDR_HIGHDR -> p += "highdr"
            Configuration.Hdr.HDR_LOWDR -> p += "lowdr"
            else -> Unit
        }
        when (c.orientation) {
            Configuration.Orientation.ORIENTATION_PORT -> p += "port"
            Configuration.Orientation.ORIENTATION_LAND -> p += "land"
            Configuration.Orientation.ORIENTATION_SQUARE -> p += "square"
            else -> Unit
        }
        when (c.uiModeType) {
            Configuration.UiModeType.UI_MODE_TYPE_DESK -> p += "desk"
            Configuration.UiModeType.UI_MODE_TYPE_CAR -> p += "car"
            Configuration.UiModeType.UI_MODE_TYPE_TELEVISION -> p += "television"
            Configuration.UiModeType.UI_MODE_TYPE_APPLIANCE -> p += "appliance"
            Configuration.UiModeType.UI_MODE_TYPE_WATCH -> p += "watch"
            Configuration.UiModeType.UI_MODE_TYPE_VRHEADSET -> p += "vrheadset"
            else -> Unit
        }
        when (c.uiModeNight) {
            Configuration.UiModeNight.UI_MODE_NIGHT_NIGHT -> p += "night"
            Configuration.UiModeNight.UI_MODE_NIGHT_NOTNIGHT -> p += "notnight"
            else -> Unit
        }
        if (c.density != 0) p += density(c.density)
        when (c.touchscreen) {
            Configuration.Touchscreen.TOUCHSCREEN_NOTOUCH -> p += "notouch"
            Configuration.Touchscreen.TOUCHSCREEN_STYLUS -> p += "stylus"
            Configuration.Touchscreen.TOUCHSCREEN_FINGER -> p += "finger"
            else -> Unit
        }
        when (c.keysHidden) {
            Configuration.KeysHidden.KEYS_HIDDEN_KEYSEXPOSED -> p += "keysexposed"
            Configuration.KeysHidden.KEYS_HIDDEN_KEYSHIDDEN -> p += "keyshidden"
            Configuration.KeysHidden.KEYS_HIDDEN_KEYSSOFT -> p += "keyssoft"
            else -> Unit
        }
        when (c.keyboard) {
            Configuration.Keyboard.KEYBOARD_NOKEYS -> p += "nokeys"
            Configuration.Keyboard.KEYBOARD_QWERTY -> p += "qwerty"
            Configuration.Keyboard.KEYBOARD_TWELVEKEY -> p += "12key"
            else -> Unit
        }
        when (c.navHidden) {
            Configuration.NavHidden.NAV_HIDDEN_NAVEXPOSED -> p += "navexposed"
            Configuration.NavHidden.NAV_HIDDEN_NAVHIDDEN -> p += "navhidden"
            else -> Unit
        }
        when (c.navigation) {
            Configuration.Navigation.NAVIGATION_NONAV -> p += "nonav"
            Configuration.Navigation.NAVIGATION_DPAD -> p += "dpad"
            Configuration.Navigation.NAVIGATION_TRACKBALL -> p += "trackball"
            Configuration.Navigation.NAVIGATION_WHEEL -> p += "wheel"
            else -> Unit
        }
        if (c.screenWidth != 0 && c.screenHeight != 0) p += "${c.screenWidth}x${c.screenHeight}"
        if (c.sdkVersion != 0) p += if (c.sdkVersionMinor != 0) "v${c.sdkVersion}.${c.sdkVersionMinor}" else "v${c.sdkVersion}"
        return p.joinToString("-")
    }

    /** BCP-47 `en-US` → `en-rUS`; script or variant tags → `b+sr+Latn` (aapt2). */
    public fun locale(tag: String): String {
        val parts = tag.split('-', '_')
        return when {
            parts.size == 1 -> parts[0]
            parts.size == 2 && parts[1].length == 2 && parts[0].length in 2..3 -> "${parts[0]}-r${parts[1].uppercase()}"
            else -> "b+" + parts.joinToString("+")
        }
    }

    private fun density(d: Int): String = when (d) {
        LDPI -> "ldpi"
        MDPI -> "mdpi"
        TVDPI -> "tvdpi"
        HDPI -> "hdpi"
        XHDPI -> "xhdpi"
        XXHDPI -> "xxhdpi"
        XXXHDPI -> "xxxhdpi"
        ANYDPI -> "anydpi"
        NODPI -> "nodpi"
        else -> "${d}dpi"
    }

    private const val LDPI = 120
    private const val MDPI = 160
    private const val TVDPI = 213
    private const val HDPI = 240
    private const val XHDPI = 320
    private const val XXHDPI = 480
    private const val XXXHDPI = 640
    private const val ANYDPI = 0xfffe
    private const val NODPI = 0xffff
}
