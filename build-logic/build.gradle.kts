plugins { `kotlin-dsl` }

dependencies {
    // The convention plugin applies the Kotlin plugin, so its artefact is on the build-logic classpath.
    implementation(libs.plugins.kotlin.jvm.map { "org.jetbrains.kotlin:kotlin-gradle-plugin:${it.version}" })
}
