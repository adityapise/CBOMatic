// Demo bank app (DESIGN §10 #2): one R8 release AAB, signed with the zoo release key; regenerate.sh makes the
// universal APK from it with bundletool. One ABI only (arm64-v8a) to keep SQLCipher's native library within the
// A.11 size budget.
plugins { alias(libs.plugins.android.application) }

val keys = rootDir.resolve("../keys")
android {
    namespace = "dev.droidcbom.demobank"
    compileSdk = 36
    buildToolsVersion = "36.0.0"
    defaultConfig {
        applicationId = "dev.droidcbom.demobank"
        minSdk = 24
        targetSdk = 36
        versionCode = 1
        versionName = "0.1-demo"
        ndk { abiFilters += "arm64-v8a" }
    }
    signingConfigs {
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
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.getByName("zooRelease")
            vcsInfo.include = false
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    // Off for the AAB and the universal APK. regenerate.sh passes -PinstalledSet in a separate build for the installed
    // split set, so that the native library gets its own split_config.arm64_v8a.apk, as in a Play install.
    bundle { abi { enableSplit = providers.gradleProperty("installedSet").isPresent } }
    lint {
        abortOnError = false
        checkReleaseBuilds = false
    }
    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }
}
kotlin { jvmToolchain(21) }
dependencies {
    implementation(libs.kotlin.stdlib)
    implementation(libs.okhttp)
    implementation(libs.retrofit)
    implementation(libs.sqlcipher)
    implementation(libs.androidx.sqlite)
}

// Universal APK (A.11): `bundletool build-apks --mode=universal` with the zoo release key. bundletool from Google Maven
// has no bundled aapt2, so --aapt2 points at the SDK build-tools (M0-02). Run by regenerate.sh.
val bundletool: Configuration by configurations.creating
dependencies { bundletool(libs.bundletool) }

// Installed split set (FIX05, DESIGN §4.6): `build-apks --mode=default`, then `extract-apks` for the one device of the
// project's device-spec.json (arm64-v8a, xxhdpi, en-US, API 34). regenerate.sh renames the pieces as `adb pull` gives them
// (base.apk, split_config.<x>.apk) into fixtures/bin/demo-bank-installed/. Offline once bundletool is in the cache.
val installedApks = tasks.register<JavaExec>("installedApks") {
    dependsOn("bundleRelease")
    val aab = layout.buildDirectory.file("outputs/bundle/release/app-release.aab")
    val apks = layout.buildDirectory.file("outputs/installed/demo-bank-default.apks")
    val sdk = providers.environmentVariable("ANDROID_HOME").orElse(providers.environmentVariable("ANDROID_SDK_ROOT"))
    val exe = if (System.getProperty("os.name").startsWith("Windows")) ".exe" else ""
    classpath = bundletool
    mainClass.set("com.android.tools.build.bundletool.BundleToolMain")
    outputs.file(apks)
    doFirst { apks.get().asFile.delete() }
    argumentProviders.add(CommandLineArgumentProvider {
        listOf(
            "build-apks", "--mode=default",
            "--bundle=${aab.get().asFile}", "--output=${apks.get().asFile}",
            "--aapt2=${sdk.get()}/build-tools/36.0.0/aapt2$exe",
            "--ks=${keys.resolve("zoo-release.p12")}", "--ks-pass=pass:zoo-test-only",
            "--ks-key-alias=zoo-release", "--key-pass=pass:zoo-test-only",
        )
    })
}
tasks.register<JavaExec>("installedSplits") {
    dependsOn(installedApks)
    val apks = layout.buildDirectory.file("outputs/installed/demo-bank-default.apks")
    val device = layout.buildDirectory.dir("outputs/installed/device")
    val spec = rootDir.resolve("device-spec.json")
    classpath = bundletool
    mainClass.set("com.android.tools.build.bundletool.BundleToolMain")
    outputs.dir(device)
    doFirst { device.get().asFile.deleteRecursively() }
    argumentProviders.add(CommandLineArgumentProvider {
        listOf("extract-apks", "--apks=${apks.get().asFile}", "--output-dir=${device.get().asFile}", "--device-spec=$spec")
    })
}
tasks.register<JavaExec>("universalApk") {
    dependsOn("bundleRelease")
    val aab = layout.buildDirectory.file("outputs/bundle/release/app-release.aab")
    val apks = layout.buildDirectory.file("outputs/universal/demo-bank.apks")
    val sdk = providers.environmentVariable("ANDROID_HOME").orElse(providers.environmentVariable("ANDROID_SDK_ROOT"))
    val exe = if (System.getProperty("os.name").startsWith("Windows")) ".exe" else ""
    classpath = bundletool
    mainClass.set("com.android.tools.build.bundletool.BundleToolMain")
    outputs.file(apks)
    doFirst { apks.get().asFile.delete() }
    argumentProviders.add(CommandLineArgumentProvider {
        listOf(
            "build-apks", "--mode=universal",
            "--bundle=${aab.get().asFile}", "--output=${apks.get().asFile}",
            "--aapt2=${sdk.get()}/build-tools/36.0.0/aapt2$exe",
            "--ks=${keys.resolve("zoo-release.p12")}", "--ks-pass=pass:zoo-test-only",
            "--ks-key-alias=zoo-release", "--key-pass=pass:zoo-test-only",
        )
    })
}
