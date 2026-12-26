// M0-02 spike (throwaway). Standalone build: ./gradlew -p spikes/e3-manifest run
pluginManagement { repositories { gradlePluginPortal(); mavenCentral() } }
dependencyResolutionManagement {
    repositories {
        exclusiveContent {
            forRepository { google() }
            filter { includeGroup("com.android.tools.build") }
        }
        mavenCentral()
    }
}
rootProject.name = "e3-manifest"
