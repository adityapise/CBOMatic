plugins {
    id("cbomatic.kotlin-jvm")
    `java-test-fixtures`
}

kotlin { explicitApi() }

dependencies {
    implementation(project(":api"))
    implementation(project(":proto"))
    implementation(libs.dexlib2)
    implementation(libs.arsclib)
    implementation(libs.apksig)
    // D8 converts the class files of a library. AAR and JAR scanning is off in v0.1.2, so D8 is not shipped (REL12).
    compileOnly(libs.r8)
    testImplementation(libs.r8)
    implementation(libs.bcprov)
    implementation(libs.bcpkix)
    constraints {
        // dexlib2 3.0.10 pulls Guava 31.1-android (3 advisories); 33.8.0-android gives identical results (M0-08).
        implementation(libs.guava)
    }
    testFixturesImplementation(project(":api"))
    testFixturesImplementation(project(":proto"))
    testFixturesImplementation(libs.arsclib)
    testFixturesImplementation(libs.smali)
    testFixturesImplementation(libs.bcprov)
    testFixturesImplementation(libs.bcpkix)
    testFixturesImplementation(testFixtures(project(":engine")))
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(kotlin("test"))
    testImplementation(libs.smali)
    testImplementation(libs.jelf)
    testImplementation(libs.jazzer.junit)
    testImplementation(testFixtures(project(":engine")))
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}
