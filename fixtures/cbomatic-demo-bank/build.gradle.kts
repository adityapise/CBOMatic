plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.kotlin.android) apply false // classpath only: Kotlin 2.5.0 for AGP built-in Kotlin
}
