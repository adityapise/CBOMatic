// M0-08 dependency report (throwaway). ./gradlew -p spikes/m008-deps deps -q
rootProject.name = "m008-deps"
dependencyResolutionManagement {
    repositories {
        exclusiveContent {
            forRepository { google() }
            filter { includeGroup("com.android.tools.smali"); includeGroup("com.android.tools"); includeGroup("com.android.tools.build") }
        }
        mavenCentral()
    }
    versionCatalogs { create("libs") { from(files("../../gradle/libs.versions.toml")) } }
}
