plugins {
    kotlin("jvm") version "2.5.0"
    id("com.google.protobuf") version "0.10.1"
    application
}

kotlin { jvmToolchain(21) }

val protobufVersion = "4.37.0"
val bundletoolTool: Configuration by configurations.creating

dependencies {
    implementation("io.github.reandroid:ARSCLib:1.4.0")
    implementation("com.google.protobuf:protobuf-kotlin-lite:$protobufVersion")
    // Spike only: makes the .apks input from the test app's AAB. Apache-2.0.
    bundletoolTool("com.android.tools.build:bundletool:1.18.3")
}

sourceSets.main {
    proto {
        srcDir("src/main/aapt2-proto")
        srcDir("src/main/bundletool-proto")
    }
}

protobuf {
    protoc { artifact = "com.google.protobuf:protoc:$protobufVersion" }
    generateProtoTasks {
        all().configureEach {
            builtins {
                named("java") { option("lite") }
                create("kotlin") { option("lite") }
            }
        }
    }
}

application { mainClass.set("e3.MainKt") }

// ---- Inputs ----
val testApp = file("testapp/app/build/outputs")
val apksOut = layout.buildDirectory.file("inputs/app-release.apks")
val buildApks by tasks.registering(JavaExec::class) {
    classpath = bundletoolTool
    mainClass.set("com.android.tools.build.bundletool.BundleToolMain")
    val out = apksOut.get().asFile
    doFirst { out.parentFile.mkdirs(); out.delete() }
    args(
        "build-apks", "--bundle=${testApp}/bundle/release/app-release.aab", "--output=${out.path}",
        "--ks=${file("testapp/app/spike-test-only.p12").path}", "--ks-pass=pass:spike-test-only",
        "--ks-key-alias=spike", "--key-pass=pass:spike-test-only",
        // The Maven bundletool jar has no bundled aapt2; use the SDK's.
        "--aapt2=" + (providers.environmentVariable("ANDROID_HOME").get() + "/build-tools/36.0.0/" +
            if (System.getProperty("os.name").startsWith("Windows")) "aapt2.exe" else "aapt2"),
    )
    outputs.file(out)
}

tasks.named<JavaExec>("run") {
    dependsOn(buildApks)
    args(
        "${testApp}/apk/release/app-release.apk",
        "${testApp}/bundle/release/app-release.aab",
        apksOut.get().asFile.path,
        file("../e1-dexlib2/input/com.beemdevelopment.aegis_82.apk").path,
    )
}
