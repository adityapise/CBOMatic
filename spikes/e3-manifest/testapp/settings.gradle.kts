// M0-02 test app (throwaway): source of our own APK / AAB / .apks inputs.
pluginManagement { repositories { google(); mavenCentral(); gradlePluginPortal() } }
dependencyResolutionManagement { repositories { google(); mavenCentral() } }
rootProject.name = "e3-testapp"
include(":app")
