// CBOMatic demo bank app (DESIGN §10 #2, A.11): a separate Gradle build, not part of the main settings.gradle.kts.
// Built only by fixtures/regenerate.sh. Not a real bank; every key and certificate in it is a test value.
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
rootProject.name = "cbomatic-demo-bank"
include(":app")
