// zoo-kotlin: cases kt001..kt056 in Kotlin, Kotlin stdlib only (DESIGN A.11). Its AAB adds the dynamic feature
// :zoo_feature (case kt054); its debug build also carries :zoo-kotlin-dup (case kt053).
plugins {
    alias(libs.plugins.android.application)
}
android {
    namespace = "zoo"
    defaultConfig { applicationId = "dev.droidcbom.zoo.kotlin" }
    dynamicFeatures += setOf(":zoo_feature")
}
kotlin { jvmToolchain(21) }
dependencies {
    implementation(libs.kotlin.stdlib)
    debugImplementation(project(":zoo-kotlin-dup"))
}
