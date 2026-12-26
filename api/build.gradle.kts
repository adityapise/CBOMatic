plugins {
    id("cbomatic.kotlin-jvm")
    alias(libs.plugins.kotlin.serialization)
}

kotlin { explicitApi() }

dependencies {
    api(libs.kotlinx.serialization.json)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(kotlin("test"))
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}
