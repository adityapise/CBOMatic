import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("jvm") version "2.5.0"
    application
}
kotlin {
    jvmToolchain(21)
    compilerOptions { jvmTarget.set(JvmTarget.JVM_17); freeCompilerArgs.add("-Xjdk-release=17") }
}
tasks.withType<JavaCompile>().configureEach { options.release.set(17) }

// Separate classpaths so size and licences can be measured per library.
val networknt: Configuration by configurations.creating
val harrel: Configuration by configurations.creating
dependencies {
    networknt("com.networknt:json-schema-validator:3.0.9")
    harrel("dev.harrel:json-schema:1.9.1")
    harrel("com.sanctionco.jmail:jmail:2.1.0")   // optional dep of harrel, needed by format checks (idn-email)
    implementation("com.networknt:json-schema-validator:3.0.9") {
        if (providers.gradleProperty("slim").isPresent) {
            exclude(group = "tools.jackson.dataformat", module = "jackson-dataformat-yaml")
            exclude(group = "org.snakeyaml", module = "snakeyaml-engine")
        }
    }
    if (providers.gradleProperty("slim").isPresent) runtimeOnly("org.slf4j:slf4j-nop:2.0.20")
    implementation("dev.harrel:json-schema:1.9.1")
    implementation("com.sanctionco.jmail:jmail:2.1.0")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.13.0")
}
application { mainClass.set("e13.MainKt"); applicationName = "e13" }

tasks.register("depReport") {
    val nn = networknt; val hr = harrel
    doLast {
        for ((label, c) in listOf("networknt" to nn, "harrel" to hr)) {
            val files = c.resolvedConfiguration.resolvedArtifacts
            println("== $label: ${files.size} jars, ${files.sumOf { it.file.length() } / 1024} KiB")
            files.sortedBy { it.moduleVersion.id.toString() }.forEach {
                println("  ${it.moduleVersion.id}  ${it.file.length() / 1024} KiB")
            }
        }
    }
}
