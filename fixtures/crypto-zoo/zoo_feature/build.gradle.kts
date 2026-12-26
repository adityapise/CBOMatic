// Case kt054 (DESIGN A.11): dynamic-feature module of the zoo-kotlin AAB, to show all bundle modules are scanned.
plugins {
    alias(libs.plugins.android.dynamic.feature)
}
android {
    namespace = "zoo.feature"
    compileSdk = 36
    buildToolsVersion = "36.0.0"
    defaultConfig { minSdk = 24 }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}
kotlin { jvmToolchain(21) }
dependencies {
    implementation(project(":zoo-kotlin"))
    implementation(libs.kotlin.stdlib)
}
