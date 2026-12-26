// Crypto zoo root (DESIGN A.11; pins from spikes/results/M0-09-android-F2-F6.md).
// Shared settings of the app modules; the shared resources go only into the ones that run the cases. R8 full mode is the AGP default since 8.0
// (M0-09 F6). There are NO keep rules: R8 may rename, inline and outline the cases.
import com.android.build.api.dsl.ApplicationExtension

plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.android.dynamic.feature) apply false
    alias(libs.plugins.kotlin.android) apply false // classpath only: Kotlin 2.5.0 for AGP built-in Kotlin
}

val keys = rootDir.resolve("../keys")
val caseApps = setOf("zoo-java", "zoo-kotlin", "zoo-strenc")
val zooApps = caseApps + setOf("zoo-packer", "zoo-media")

subprojects {
    if (name !in zooApps) return@subprojects
    plugins.withId("com.android.application") {
        extensions.configure<ApplicationExtension> {
            compileSdk = 36
            buildToolsVersion = "36.0.0"
            defaultConfig {
                minSdk = 24
                targetSdk = 36
                versionCode = 1
                versionName = "0.1-zoo"
            }
            signingConfigs {
                getByName("debug") {
                    storeFile = keys.resolve("zoo-debug.p12")
                    storePassword = "zoo-test-only"
                    keyAlias = "zoo-debug"
                    keyPassword = "zoo-test-only"
                }
                create("zooRelease") {
                    storeFile = keys.resolve("zoo-release.p12")
                    storePassword = "zoo-test-only"
                    keyAlias = "zoo-release"
                    keyPassword = "zoo-test-only"
                }
            }
            buildTypes {
                getByName("release") {
                    isMinifyEnabled = true
                    isShrinkResources = false
                    proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"))
                    signingConfig = signingConfigs.getByName("zooRelease")
                    vcsInfo.include = false // no git SHA in the artefact: bytes must not depend on the commit
                }
            }
            compileOptions {
                sourceCompatibility = JavaVersion.VERSION_17
                targetCompatibility = JavaVersion.VERSION_17
            }
            lint {
                abortOnError = false
                checkReleaseBuilds = false
            }
            packaging { resources { excludes += setOf("META-INF/*.version", "META-INF/*.kotlin_module", "kotlin/**", "DebugProbesKt.bin") } }
            dependenciesInfo {
                includeInApk = false
                includeInBundle = false
            }
            if (name in caseApps) {
                sourceSets.getByName("main") {
                    res.srcDir(rootDir.resolve("shared/res"))
                    assets.srcDir(rootDir.resolve("shared/assets"))
                }
            }
        }
    }
}
