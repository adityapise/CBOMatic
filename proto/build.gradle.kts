// Generated aapt2 and bundletool classes (Kotlin-lite) from the vendored .proto files (A.13; proto/README.md).
plugins {
    id("cbomatic.kotlin-jvm")
    alias(libs.plugins.protobuf)
}

dependencies {
    api(libs.protobuf.kotlin.lite)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(kotlin("test"))
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

// The vendored files use bare imports ("Configuration.proto", "config.proto"), so each folder is its own root.
sourceSets.main {
    proto {
        setSrcDirs(listOf("src/main/proto/aapt2", "src/main/proto/bundletool"))
    }
}

protobuf {
    protoc { artifact = libs.protoc.get().toString() }
    generateProtoTasks {
        all().configureEach {
            builtins {
                named("java") { option("lite") }
                create("kotlin") { option("lite") }
            }
        }
    }
}

// :proto does not depend on :api, so the convention plugin's API opt-in marker does not exist here.
kotlin { compilerOptions { optIn.set(emptyList()) } }
