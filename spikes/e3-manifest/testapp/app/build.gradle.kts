plugins { id("com.android.application") }

android {
    namespace = "dev.droidcbom.e3app"
    compileSdk = 36
    defaultConfig {
        applicationId = "dev.droidcbom.e3app"
        minSdk = 23
        targetSdk = 36
        versionCode = 1234
        versionName = "1.2.3-e3"
    }
    signingConfigs {
        create("spike") {
            storeFile = file("spike-test-only.p12")
            storePassword = "spike-test-only"
            keyAlias = "spike"
            keyPassword = "spike-test-only"
        }
    }
    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"))
            signingConfig = signingConfigs.getByName("spike")
        }
    }
}
