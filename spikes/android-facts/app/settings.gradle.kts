// M0-09 spike (throwaway): runtime facts F2-F4 on emulators. Results go to logcat tag M009.
pluginManagement { repositories { google(); mavenCentral(); gradlePluginPortal() } }
dependencyResolutionManagement { repositories { google(); mavenCentral() } }
rootProject.name = "m009-facts"
include(":app")
