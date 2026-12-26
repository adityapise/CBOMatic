// Case kt053 (DESIGN A.11): a copy of case kt001 in its own library module. The zoo-kotlin debug build dexes library
// modules apart, so this class lands outside classes.dex (classes2.dex or later; regenerate.sh checks it).
plugins {
    alias(libs.plugins.android.library)
}
android {
    namespace = "zoo.dup"
    compileSdk = 36
    buildToolsVersion = "36.0.0"
    defaultConfig { minSdk = 24 }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}
kotlin { jvmToolchain(21) }
dependencies { implementation(libs.kotlin.stdlib) }
