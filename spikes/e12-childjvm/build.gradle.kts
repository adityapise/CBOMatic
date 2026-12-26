import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("jvm") version "2.5.0"
    kotlin("plugin.serialization") version "2.5.0"
    application
}
kotlin {
    jvmToolchain(21)
    compilerOptions { jvmTarget.set(JvmTarget.JVM_17); freeCompilerArgs.add("-Xjdk-release=17") }
}
tasks.withType<JavaCompile>().configureEach { options.release.set(17) }
dependencies { implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.13.0") }
application {
    mainClass.set("e12.MainKt")
    applicationName = "e12"
    applicationDefaultJvmArgs = listOf("-Xmx512m")   // the parent's fixed heap (DESIGN §4.4)
}
