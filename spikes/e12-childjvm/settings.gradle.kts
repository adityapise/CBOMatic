// M0-04 spike (throwaway). Standalone build: ./gradlew -p spikes/e12-childjvm installDist
pluginManagement { repositories { gradlePluginPortal(); mavenCentral() } }
dependencyResolutionManagement { repositories { mavenCentral() } }
rootProject.name = "e12-childjvm"
