package dev.cbomatic.fixtures.android

/** One NSC configuration of the fixture app: qualifiers (`""`, `v24`) and the base-config cleartext flag. */
data class NscConfig(val qualifiers: String, val cleartextPermitted: Boolean)

/** A fixture app; [AxmlBuilder] writes it as an APK, [AabProtoBuilder] as an AAB module (A.18). */
data class AppSpec(
    val packageName: String = "com.example.bank",
    val versionCode: Int = 42,
    val versionName: String = "4.2.0",
    val minSdk: Int = 23,
    val targetSdk: Int = 34,
    val debuggable: Boolean = false,
    val usesCleartextTraffic: Boolean? = false,
    val applicationClass: String = ".BankApp",
    val label: String = "Bank",
    val launcher: String = ".MainActivity",
    val activities: List<String> = listOf(".SettingsActivity"),
    val services: List<String> = listOf("com.example.sync.SyncService"),
    val receivers: List<String> = listOf("BootReceiver"),
    val permissions: List<String> = listOf("android.permission.INTERNET", "android.permission.CAMERA"),
    val nsc: List<NscConfig> = listOf(NscConfig("", false), NscConfig("v24", true)),
    /** APK path per NSC configuration; R8 shortens them (`res/a1.xml`). */
    val apkNscPaths: List<String> = listOf("res/xml/network_security_config.xml", "res/xml-v24/network_security_config.xml"),
    val split: String? = null,
    val isSplitRequired: Boolean = false,
    /** `android:requiredSplitTypes`, as Play writes it: `base__abi,base__density` (§4.6). */
    val requiredSplitTypes: String? = null,
    /** `android:splitTypes` of a split: `base__abi`. */
    val splitTypes: String? = null,
    /** `<meta-data android:name="com.android.vending.splits.required" android:value="true"/>`. */
    val playSplitsRequired: Boolean = false,
)

/** Resource IDs the APK table assigned; the AAB builder reuses them so both front ends agree. */
data class ResIds(val labelId: Int, val nscId: Int?)
