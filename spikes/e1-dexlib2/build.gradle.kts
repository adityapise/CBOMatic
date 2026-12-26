plugins {
    kotlin("jvm") version "2.5.0"
    application
}

kotlin { jvmToolchain(21) }

val r8Tool: Configuration by configurations.creating
val bigJars: Configuration by configurations.creating { isTransitive = false }

dependencies {
    implementation("com.android.tools.smali:smali-dexlib2:3.0.10")
    // M0-08: -PguavaNew checks dexlib2 with a Guava that has no open advisories.
    if (providers.gradleProperty("guavaNew").isPresent) implementation("com.google.guava:guava:33.8.0-android")
    // Spike only: d8/R8 to produce DEX 039/040/041 and an R8 full-mode output. BSD-3-Clause.
    r8Tool("com.android.tools:r8:9.6.3")
    // Large class inputs so DEX files have many methods (and 041 gets several sections).
    bigJars("org.jetbrains.kotlin:kotlin-stdlib:2.5.0")
    bigJars("org.jetbrains.kotlin:kotlin-compiler-embeddable:2.5.0")
}

application { mainClass.set("e1.MainKt") }

// ---- Input generation ----
val sdkDir: String = providers.environmentVariable("ANDROID_HOME").orNull
    ?: error("ANDROID_HOME not set")
val androidJar = file("$sdkDir/platforms/android-36/android.jar")
val inputsDir = layout.buildDirectory.dir("inputs")

val compileInputs by tasks.registering(JavaCompile::class) {
    source = fileTree("src/inputs/java")
    classpath = files()
    destinationDirectory.set(layout.buildDirectory.dir("inputs-classes"))
    options.release.set(17)
}
val inputsKt: SourceSet by sourceSets.creating
dependencies { "inputsKtImplementation"("org.jetbrains.kotlin:kotlin-stdlib:2.5.0") }

val inputsJar by tasks.registering(Jar::class) {
    from(compileInputs)
    archiveFileName.set("app-classes.jar")
    destinationDirectory.set(layout.buildDirectory.dir("inputs-jar"))
}
val spacedJar by tasks.registering(Jar::class) {
    from(inputsKt.output)
    archiveFileName.set("spaced-classes.jar")
    destinationDirectory.set(layout.buildDirectory.dir("inputs-jar"))
}

fun dexTask(name: String, mainClass: String, outDir: String, args: List<String>, sysProps: Map<String, String> = emptyMap(), withBig: Boolean = true, jar: TaskProvider<Jar> = inputsJar) =
    tasks.register<JavaExec>(name) {
        dependsOn(jar)
        classpath = r8Tool
        this.mainClass.set(mainClass)
        val out = inputsDir.get().dir(outDir).asFile
        doFirst { out.deleteRecursively(); out.mkdirs() }
        systemProperties(sysProps)
        val inputs = mutableListOf(jar.get().archiveFile.get().asFile.path)
        if (withBig) inputs += bigJars.files.map { it.path }
        setArgs(listOf("--release", "--output", out.path, "--lib", androidJar.path) + args + inputs)
        outputs.dir(out)
    }

val d8 = "com.android.tools.r8.D8"
val r8 = "com.android.tools.r8.R8"
val dex038 = dexTask("dex038", d8, "d8-api26-v038", listOf("--min-api", "26"))
val dex039 = dexTask("dex039", d8, "d8-api28-v039", listOf("--min-api", "28"))
val dex040 = dexTask("dex040", d8, "d8-api36-v040", listOf("--min-api", "36"))
val dex040Spaced = dexTask("dex040Spaced", d8, "d8-api30-spaced", listOf("--min-api", "30"), withBig = false, jar = spacedJar)
val dex041 = dexTask("dex041", d8, "d8-api36-v041-container", listOf("--min-api", "36"),
    mapOf("com.android.tools.r8.dexContainerExperiment" to "true"))
val r8Full = tasks.register<JavaExec>("r8Full") {
    dependsOn(inputsJar)
    classpath = r8Tool
    mainClass.set(r8)
    val out = inputsDir.get().dir("r8-full-api26").asFile
    doFirst { out.deleteRecursively(); out.mkdirs() }
    // R8 command line runs in full mode unless --pg-compat is given.
    setArgs(listOf("--release", "--min-api", "26", "--output", out.path, "--lib", androidJar.path,
        "--pg-conf", file("r8-rules.pro").path, inputsJar.get().archiveFile.get().asFile.path) +
        bigJars.files.filter { it.name.startsWith("kotlin-stdlib") }.map { it.path })
    outputs.dir(out)
}
val r8FullBig = tasks.register<JavaExec>("r8FullBig") {
    dependsOn(inputsJar)
    classpath = r8Tool
    mainClass.set(r8)
    maxHeapSize = "6g"
    val out = inputsDir.get().dir("r8-full-big-api26").asFile
    doFirst { out.deleteRecursively(); out.mkdirs() }
    setArgs(listOf("--release", "--min-api", "26", "--output", out.path, "--lib", androidJar.path,
        "--pg-conf", file("r8-rules-big.pro").path, "--pg-map-output", layout.buildDirectory.file("r8-big-mapping.txt").get().asFile.path,
        inputsJar.get().archiveFile.get().asFile.path) + bigJars.files.map { it.path })
    outputs.dir(out)
}
val r8Version by tasks.registering(JavaExec::class) {
    classpath = r8Tool
    mainClass.set(r8)
    args("--version")
}

tasks.named<JavaExec>("run") {
    dependsOn(dex038, dex039, dex040, dex040Spaced, dex041, r8Full, r8FullBig, r8Version)
    // Inputs: every generated output dir, plus any APK the owner put in input/ (git-ignored).
    args(inputsDir.get().asFile.path, file("input").path)
    maxHeapSize = "4g"
}
