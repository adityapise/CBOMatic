plugins { id("com.android.application") }

android {
    namespace = "dev.droidcbom.facts"
    compileSdk = 36
    defaultConfig {
        applicationId = "dev.droidcbom.facts"
        minSdk = 24
        targetSdk = (findProperty("m010TargetSdk") as String?)?.toInt() ?: 36   // M0-10: -Pm010TargetSdk=27 variant
        versionCode = 1
        versionName = "m009"
    }
}
