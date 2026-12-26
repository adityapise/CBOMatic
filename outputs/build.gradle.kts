plugins {
    id("cbomatic.kotlin-jvm")
    alias(libs.plugins.kotlin.serialization)
    `java-test-fixtures`
}

kotlin { explicitApi() }

dependencies {
    implementation(project(":api"))
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.json.schema.validator) {
        // Slim: no YAML support needed (M0-05).
        exclude(group = "tools.jackson.dataformat", module = "jackson-dataformat-yaml")
        exclude(group = "org.snakeyaml", module = "snakeyaml-engine")
    }
    runtimeOnly(libs.slf4j.nop)
    // The strict HTML, Markdown and CSV checks, shared with the hostile-string test of :cli (T09).
    testFixturesImplementation(project(":api"))
    testFixturesImplementation(kotlin("test"))
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(kotlin("test"))
    // Parsing only; never its validate() (needs networknt 2.x, M0-08).
    testImplementation(libs.cyclonedx.core)
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}
