// Convention plugin for every CBOMatic module (DESIGN Appendix A.13).
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("org.jetbrains.kotlin.jvm")
}

group = "dev.cbomatic"

java {
    toolchain { languageVersion.set(JavaLanguageVersion.of(21)) }
}

kotlin {
    jvmToolchain(21)
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        freeCompilerArgs.add("-Xjdk-release=17")
        allWarningsAsErrors.set(true)
    }
}

tasks.withType<JavaCompile>().configureEach { options.release.set(17) }

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
    // Test temp files, including the deliberately hostile fixtures, stay under the module's build/ folder on the
    // repo drive instead of the user's temp folder on C: (owner, 22 Dec 2026). Not a task input (no cache-key churn).
    val testTmp = layout.buildDirectory.dir("tmp/test-tmp/$name")
    jvmArgumentProviders.add(CommandLineArgumentProvider { listOf("-Djava.io.tmpdir=" + testTmp.get().asFile.absolutePath) })
    doFirst {
        val dir = testTmp.get().asFile.apply { mkdirs() }.absolutePath
        // Processes the tests start (installed launcher, scan child JVMs) take their temp folder from these.
        environment("TMP", dir)
        environment("TEMP", dir)
        environment("TMPDIR", dir)
    }
}

// Jazzer targets (A.18; docs/fuzzing.md). Without JAZZER_FUZZ=1 (or -PjazzerFuzz) they run their committed seeds as
// normal tests.
val jazzerFuzz = providers.environmentVariable("JAZZER_FUZZ").orElse(providers.gradleProperty("jazzerFuzz").map { it.ifEmpty { "1" } })
    .map { it.isNotEmpty() && it != "0" && it != "false" }.orElse(false)
val writeFuzzSeeds = providers.gradleProperty("writeFuzzSeeds").map { it != "false" }.orElse(false)
val fuzzFilter = gradle.startParameter.taskNames.any { "Fuzz" in it }
tasks.withType<Test>().configureEach {
    inputs.property("jazzerFuzz", jazzerFuzz)
    // `./gradlew test --tests "*Fuzz*"` runs in every module; the ones without fuzz targets must not fail it.
    if (fuzzFilter) filter.isFailOnNoMatchingTests = false
    if (jazzerFuzz.get()) {
        // One JVM per target (Jazzer fuzzes one per process), several at a time. A campaign is never up to date.
        include("**/*FuzzTest.class")
        forkEvery = 1
        maxParallelForks = (Runtime.getRuntime().availableProcessors() / 2).coerceAtLeast(1)
        environment("JAZZER_FUZZ", "1")
        outputs.upToDateWhen { false }
    }
    if (writeFuzzSeeds.get()) {
        systemProperty("cbomatic.writeFuzzSeeds", "true")
        outputs.upToDateWhen { false }
    }
}

tasks.withType<AbstractArchiveTask>().configureEach {
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
}

// Every CBOMatic module may use the plug-in API it defines (DESIGN §4.1).
kotlin { compilerOptions { optIn.add("dev.cbomatic.api.ExperimentalCbomaticApi") } }
