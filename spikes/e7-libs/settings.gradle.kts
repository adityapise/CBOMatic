// M0-03 spike (throwaway). Standalone build: ./gradlew -p spikes/e7-libs installDist
pluginManagement {
    repositories { gradlePluginPortal(); mavenCentral() }
}
dependencyResolutionManagement {
    repositories { mavenCentral() }
}
rootProject.name = "e7-libs"
