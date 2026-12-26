// Crypto zoo (DESIGN A.11): a separate Gradle build. Not part of the main settings.gradle.kts; main CI needs no
// Android SDK. Built only by fixtures/regenerate.sh.
pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}
rootProject.name = "crypto-zoo"
include(":zoo-java", ":zoo-kotlin", ":zoo-strenc", ":zoo-packer", ":zoo-media")
// zoo-kotlin helpers: the case-053 duplicate (lands in its own DEX of the debug build) and the AAB feature (case 054).
include(":zoo-kotlin-dup", ":zoo_feature")
