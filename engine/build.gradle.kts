plugins {
    id("cbomatic.kotlin-jvm")
    alias(libs.plugins.kotlin.serialization)
    `java-test-fixtures`
}

kotlin { explicitApi() }

dependencies {
    implementation(project(":api"))
    testFixturesImplementation(project(":api"))
    testFixturesImplementation(project(":proto"))
    implementation(project(":proto"))
    implementation(libs.snakeyaml.engine)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.bcprov)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(kotlin("test"))
    testImplementation(libs.commons.compress)
    testImplementation(libs.jazzer.junit)
    // The real writers for the runner tests, found with ServiceLoader only: no compile-time use, so the main code
    // still never depends on :outputs (§4.1; auto-decision P19a).
    testRuntimeOnly(project(":outputs"))
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

// NestedArchiveTest builds a real nested APK over 64 MB in memory (P04b acceptance).
tasks.withType<Test>().configureEach { maxHeapSize = "1g" }
