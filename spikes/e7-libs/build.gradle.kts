import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("jvm") version "2.5.0"
    kotlin("plugin.serialization") version "2.5.0"
    application
}

// Same target as the product: JDK 21 toolchain, bytecode and API level 17.
kotlin {
    jvmToolchain(21)
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        freeCompilerArgs.add("-Xjdk-release=17")
    }
}
tasks.withType<JavaCompile>().configureEach { options.release.set(17) }

dependencies {
    // Owner decision 17 Dec 2026: full clikt (Mordant colours). -PnoJna drops JNA to test Mordant's fallback.
    implementation("com.github.ajalt.clikt:clikt:5.2.1") {
        if (providers.gradleProperty("noJna").isPresent) exclude(group = "net.java.dev.jna")
    }
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.13.0")
    implementation("org.snakeyaml:snakeyaml-engine:3.2")
}

application {
    mainClass.set("e7.MainKt")
    applicationName = "e7"
}
