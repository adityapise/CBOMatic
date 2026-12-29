// Not shipped. Nothing depends on :tools (architecture test).
plugins {
    id("cbomatic.kotlin-jvm")
    alias(libs.plugins.kotlin.serialization)
}

dependencies {
    implementation(project(":api"))
    implementation(libs.bcpkix)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.snakeyaml.engine) // corpus and fixture YAML files (T11)
    implementation(libs.dexlib2) // synthetic APK: DEX writer (T08)
    implementation(libs.arsclib) // synthetic APK: binary manifest (T08)
    constraints {
        // As in :analyzers: dexlib2 3.0.10 pulls Guava 31.1-android (3 advisories); 33.8.0-android is the pinned one (M0-08).
        implementation(libs.guava)
    }
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(kotlin("test"))
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

// DESIGN A.13: regenerates the checked-in registry table from the vendored CycloneDX 1.7.2 files.
// RegistryGeneratorTest fails the build when the checked-in file differs from a fresh run.
val registryVendorDir = layout.projectDirectory.dir("src/main/resources/cyclonedx-1.7.2")
val registryOutput = rootProject.layout.projectDirectory.file("engine/src/main/resources/cbomatic/registry/algorithms.json")

tasks.register<JavaExec>("generateRegistry") {
    group = "cbomatic"
    description = "Writes engine/src/main/resources/cbomatic/registry/algorithms.json from cryptography-defs.json."
    classpath = sourceSets.main.get().runtimeClasspath
    mainClass.set("dev.cbomatic.tools.registry.RegistryGeneratorKt")
    args(registryVendorDir.asFile.path, registryOutput.asFile.path)
}

// The Hermes opcode tables, from the vendored BytecodeList.def files.
// HermesOpcodeGeneratorTest fails the build when the checked-in file differs from a fresh run.
val hermesVendorDir = layout.projectDirectory.dir("src/main/resources/hermes")
val hermesOutput = rootProject.layout.projectDirectory.file("analyzers/src/main/resources/cbomatic/hermes/opcodes.txt")

tasks.register<JavaExec>("generateHermesOpcodes") {
    group = "cbomatic"
    description = "Writes analyzers/src/main/resources/cbomatic/hermes/opcodes.txt from the BytecodeList.def files."
    classpath = sourceSets.main.get().runtimeClasspath
    mainClass.set("dev.cbomatic.tools.hermes.HermesOpcodeGeneratorKt")
    args(hermesVendorDir.asFile.path, hermesOutput.asFile.path)
}

// DESIGN A.13 / P11a: regenerates the checked-in IANA cipher-suite table from a LOCAL copy of the IANA registry CSV
// (https://www.iana.org/assignments/tls-parameters/tls-parameters-4.csv, downloaded by the owner; never fetched here).
// Source: -Piana=<file>, else the vendored copy below once it is checked in.
val ianaSource = providers.gradleProperty("iana").map { file(it) }
    .orElse(layout.projectDirectory.file("src/main/resources/iana/tls-parameters-4.csv").asFile)
val ianaOutput = rootProject.layout.projectDirectory.file("analyzers/src/main/resources/cbomatic/iana/tls-cipher-suites.csv")

tasks.register<JavaExec>("generateIana") {
    group = "cbomatic"
    description = "Writes analyzers/src/main/resources/cbomatic/iana/tls-cipher-suites.csv from a local IANA CSV (-Piana=<file>)."
    classpath = sourceSets.main.get().runtimeClasspath
    mainClass.set("dev.cbomatic.tools.iana.IanaGeneratorKt")
    val source = ianaSource
    doFirst {
        check(source.get().isFile) { "IANA CSV not found: ${source.get()}. Download tls-parameters-4.csv and pass -Piana=<file>." }
    }
    argumentProviders += CommandLineArgumentProvider { listOf(source.get().path, ianaOutput.asFile.path) }
}

// DESIGN A.12 / P11b: builds the pin-db from LOCAL CCADB files (-Pccadb=<dir> holding sources.json and the CSV reports;
// tools/pindb/fetch.sh downloads them and is never run in CI). Writes pindb.jsonl and NOTICE next to the analyzers.
val ccadbDir = providers.gradleProperty("ccadb")
val pinDbOutput = rootProject.layout.projectDirectory.dir("analyzers/src/main/resources/cbomatic/pindb")
val cdlaText = layout.projectDirectory.file("src/main/resources/pindb/CDLA-Permissive-2.0.txt")

tasks.register<JavaExec>("buildPinDb") {
    group = "cbomatic"
    description = "Writes analyzers/src/main/resources/cbomatic/pindb/{pindb.jsonl,NOTICE} from local CCADB files (-Pccadb=<dir>)."
    classpath = sourceSets.main.get().runtimeClasspath
    mainClass.set("dev.cbomatic.tools.pindb.BuildPinDb")
    maxHeapSize = "2g"
    val dir = ccadbDir
    doFirst { check(dir.isPresent) { "pass the CCADB folder with -Pccadb=<dir> (see tools/pindb/fetch.sh)" } }
    argumentProviders += CommandLineArgumentProvider { listOf(dir.get(), pinDbOutput.asFile.path, cdlaText.asFile.path) }
}

// DESIGN A.18 / T11: the F-Droid corpus. corpus/fetch.sh (or fetch.ps1) fills the cache first; no task here uses the
// network. Cache folder: -PcorpusCache=<dir>, else CBOMATIC_CORPUS_CACHE, else ~/.cache/cbomatic-corpus.
val corpusCache = providers.gradleProperty("corpusCache")
    .orElse(providers.environmentVariable("CBOMATIC_CORPUS_CACHE"))
    .orElse(providers.systemProperty("user.home").map { "$it/.cache/cbomatic-corpus" })
val corpusScans = layout.buildDirectory.dir("corpus/scans")
val corpusAsOf = "2026-12-22" // evaluation date of every corpus scan: the day the ten versions were pinned
val repoRoot = rootProject.layout.projectDirectory
val cliHome = repoRoot.dir("cli/build/install/cbomatic")

val corpusScan = tasks.register<JavaExec>("corpusScan") {
    group = "cbomatic"
    description = "Scans the corpus apps and the protected fixtures with the installed CLI, one at a time."
    dependsOn(":cli:installDist")
    classpath = sourceSets.main.get().runtimeClasspath
    mainClass.set("dev.cbomatic.tools.corpus.CorpusScan")
    inputs.dir(cliHome).withPathSensitivity(PathSensitivity.RELATIVE)
    inputs.dir(repoRoot.dir("fixtures/bin")).withPathSensitivity(PathSensitivity.RELATIVE)
    inputs.files(corpusCache.map { fileTree(it) { include("*.apk") } }).withPathSensitivity(PathSensitivity.NAME_ONLY)
    outputs.dir(corpusScans)
    argumentProviders += CommandLineArgumentProvider {
        listOf(cliHome.asFile.path, repoRoot.asFile.path, corpusCache.get(), corpusScans.get().asFile.path, corpusAsOf)
    }
}

// DESIGN §3.10 / REL04: the published samples. samples/regenerate.ps1 and .sh run this task. It writes into the source
// tree, so it always runs. The date is the release date of v0.1.0.
tasks.register<JavaExec>("samples") {
    group = "cbomatic"
    description = "Writes the sample outputs in samples/ (demo bank app, and the Flutter app from the corpus cache)."
    dependsOn(":cli:installDist")
    classpath = sourceSets.main.get().runtimeClasspath
    mainClass.set("dev.cbomatic.tools.samples.Samples")
    val work = layout.buildDirectory.dir("samples")
    argumentProviders += CommandLineArgumentProvider {
        listOf(cliHome.asFile.path, repoRoot.asFile.path, corpusCache.get(), work.get().asFile.path, "2026-12-29")
    }
}

// Writes corpus/triage/<id>.yaml; verdicts and notes already filled in are kept. Run by hand after a new scan.
tasks.register<JavaExec>("corpusTriage") {
    group = "cbomatic"
    description = "Writes the triage files of the corpus apps (corpus/triage) for the owner's verdicts; keeps existing verdicts."
    dependsOn(corpusScan)
    classpath = sourceSets.main.get().runtimeClasspath
    mainClass.set("dev.cbomatic.tools.corpus.CorpusTriage")
    argumentProviders += CommandLineArgumentProvider { listOf(repoRoot.asFile.path, corpusScans.get().asFile.path) }
}

// Reads build/reports/zoo/recall.csv of the last `:cli:zooTest` run; without it, section 2 says so.
tasks.register<JavaExec>("corpusReport") {
    group = "cbomatic"
    description = "Writes docs/validation/v0.1.md (DESIGN A.18) from the corpus scans, the owner's triage and the zoo recall."
    dependsOn(corpusScan)
    classpath = sourceSets.main.get().runtimeClasspath
    mainClass.set("dev.cbomatic.tools.corpus.CorpusReport")
    argumentProviders += CommandLineArgumentProvider {
        listOf(repoRoot.asFile.path, corpusScans.get().asFile.path, repoRoot.file("docs/validation/v0.1.md").asFile.path)
    }
}

// DESIGN A.18 / NFR-4 / T08: the synthetic 150 MB reference APK, byte-identical on every run and OS. bench/*.apk is
// git-ignored; bench/reference.lock holds its SHA-256 and the task fails when the file differs from it.
val synthApk = repoRoot.file("bench/synth-150m.apk")
tasks.register<JavaExec>("synthApk") {
    group = "cbomatic"
    description = "Writes bench/synth-150m.apk (NFR-4 reference input) and checks it against bench/reference.lock."
    classpath = sourceSets.main.get().runtimeClasspath
    mainClass.set("dev.cbomatic.tools.bench.SynthApk")
    maxHeapSize = "1g"
    outputs.file(synthApk)
    outputs.upToDateWhen { false } // cheap to re-check; the lock comparison is the point
    argumentProviders += CommandLineArgumentProvider { listOf(synthApk.asFile.path, repoRoot.file("bench/reference.lock").asFile.path) }
}

tasks.withType<Test>().configureEach {
    systemProperty("cbomatic.repoRoot", repoRoot.asFile.path)
    inputs.dir(repoRoot.dir("corpus")).withPathSensitivity(PathSensitivity.RELATIVE)
    systemProperty("cbomatic.registryVendorDir", registryVendorDir.asFile.path)
    systemProperty("cbomatic.registryOutput", registryOutput.asFile.path)
    inputs.dir(registryVendorDir)
    inputs.file(registryOutput)
    inputs.dir(hermesVendorDir)
    inputs.files(hermesOutput) // files, not file: the generator may not have run yet
}
