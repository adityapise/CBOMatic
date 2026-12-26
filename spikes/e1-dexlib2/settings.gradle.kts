// M0-01 spike (throwaway). Standalone build: ./gradlew -p spikes/e1-dexlib2 run
pluginManagement {
    repositories { gradlePluginPortal(); mavenCentral() }
}
dependencyResolutionManagement {
    repositories {
        exclusiveContent {
            forRepository { google() }
            filter {
                includeGroup("com.android.tools.smali")
                includeGroup("com.android.tools")
            }
        }
        mavenCentral()
    }
}
rootProject.name = "e1-dexlib2"
