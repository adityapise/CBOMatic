import org.cyclonedx.Version as CycloneDxVersion
import org.cyclonedx.gradle.BaseCyclonedxTask
import org.cyclonedx.model.Component
import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import org.gradle.api.artifacts.component.ProjectComponentIdentifier
import org.gradle.api.tasks.testing.logging.TestExceptionFormat

plugins {
    id("cbomatic.kotlin-jvm")
    application
    alias(libs.plugins.cyclonedx)
}

kotlin { explicitApi() }

dependencies {
    implementation(project(":api"))
    implementation(project(":engine"))
    implementation(project(":outputs"))
    implementation(libs.clikt)
    runtimeOnly(project(":analyzers"))
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(kotlin("test"))
    testImplementation(libs.konsist)
    testImplementation(testFixtures(project(":engine")))
    // The hostile fixtures (T05a): the android builders hand out Bouncy Castle and protobuf objects.
    testImplementation(testFixtures(project(":analyzers")))
    // The strict HTML, Markdown and CSV checks (T09).
    testImplementation(testFixtures(project(":outputs")))
    testImplementation(project(":proto"))
    testImplementation(libs.bcprov)
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
    testRuntimeOnly(libs.r8) // the tests of library scanning, which is off in the shipped tool (REL12)
}

// A.17: the launchers come from src/dist/bin (Gradle's generated start scripts are off); main class dev.cbomatic.cli.MainKt.
application { mainClass.set("dev.cbomatic.cli.MainKt") }
tasks.startScripts { enabled = false }

// Tool version (`cbomatic version`, every output): -Pversion=<ver> in the release workflow (A.17), else a dev marker.
val toolVersion: String = project.version.toString().takeUnless { it == "unspecified" } ?: "0.1.0-dev"
val versionResource = tasks.register("versionResource") {
    val dir = layout.buildDirectory.dir("generated/tool-version")
    inputs.property("version", toolVersion)
    outputs.dir(dir)
    doLast {
        val f = dir.get().file("cbomatic/tool.properties").asFile
        f.parentFile.mkdirs()
        f.writeText("version=$toolVersion\n", Charsets.UTF_8)
    }
}
sourceSets.main { resources.srcDir(versionResource) }

val releaseDir: Directory = rootProject.layout.projectDirectory.dir("release")

val thirdPartyNotices = tasks.register<ThirdPartyNotices>("thirdPartyNotices") {
    description = "Writes THIRD-PARTY-NOTICES.txt for the libraries on the runtime class path (A.17)."
    val external = configurations.runtimeClasspath.get().incoming.artifactView { componentFilter { it is ModuleComponentIdentifier } }.artifacts
    libraries.set(external.resolvedArtifacts.map { all -> all.associate { it.id.componentIdentifier.displayName to it.file.name } })
    jars.from(external.artifactFiles)
    val texts = releaseDir.dir("third-party")
    components.set(texts.file("components.txt"))
    introduction.set(texts.file("introduction.txt"))
    this.texts.from(
        project(":analyzers").file("src/main/resources/cbomatic/pindb/NOTICE"), // the CCADB attribution and the CDLA text
        project(":analyzers").file("src/main/resources/cbomatic/hermes/LICENSE"), // the opcode tables come from Hermes
        texts.file("protobuf-bsd-3-clause.txt"), texts.file("colormath-mit.txt"), texts.file("libffi-mit.txt"),
    )
    output.set(layout.buildDirectory.file("release/THIRD-PARTY-NOTICES.txt"))
}

// The tool SBOM (§11.5, A.17): the plugin lists the runtime class path, :cli:toolSbom makes the file for the zips from it.
tasks.withType<BaseCyclonedxTask>().configureEach {
    schemaVersion.set(CycloneDxVersion.VERSION_17) // what `cbomatic validate` checks
    projectType.set(Component.Type.APPLICATION)
    componentName.set("cbomatic")
    componentVersion.set(toolVersion)
    includeBomSerialNumber.set(false) // random
    includeBuildSystem.set(false)
}
tasks.cyclonedxDirectBom {
    includeConfigs.set(listOf("runtimeClasspath"))
    includeMetadataResolution.set(false) // would download every POM; ToolSbom adds the licences
}
val toolSbom = tasks.register<ToolSbom>("toolSbom") {
    description = "Writes the SBOM of CBOMatic itself into the zips' sbom/ folder (A.17; -PsbomTimestamp=<ISO time>)."
    pluginBom.set(tasks.cyclonedxBom.flatMap { it.jsonOutput })
    licences.set(releaseDir.file("third-party/components.txt"))
    ownGroup.set(project.group.toString())
    ownLicence.set("Apache-2.0")
    version.set(toolVersion)
    timestamp.set(providers.gradleProperty("sbomTimestamp"))
    output.set(layout.buildDirectory.dir("release/with-sbom"))
}

distributions {
    main {
        distributionBaseName.set("cbomatic")
        // The application plugin copies src/dist (bin/cbomatic, bin/cbomatic.bat) and the jars into the distribution.
        contents {
            filesMatching("**/bin/cbomatic") { permissions { unix("rwxr-xr-x") } }
            from(rootProject.file("examples")) { into("examples") }
            from(rootProject.file("LICENSE"), rootProject.file("NOTICE"), releaseDir.file("README.txt"))
            from(thirdPartyNotices)
            from(toolSbom)
        }
    }
}
// The release archives are the three A.17 zips below, not the plugin's zip and tar.
tasks.distZip { enabled = false }
tasks.distTar { enabled = false }

// The bundled runtimes and the release zips (A.17). The Temurin 25 JDK is outside the repository: -PjlinkJdk=<folder> or
// CBOMATIC_JLINK_JDK. Only the jlink tasks, and so the two OS zips, need it.
val jlinkJdk = providers.gradleProperty("jlinkJdk").orElse(providers.environmentVariable("CBOMATIC_JLINK_JDK"))

fun jlinkRuntime(os: ReleaseOs) = tasks.register<JlinkRuntime>("jlinkRuntime" + os.releaseName) {
    description = "Links the bundled ${os.releaseName} x64 runtime with jlink (runs only on ${os.releaseName}; needs -PjlinkJdk)."
    target.set(os)
    jdkHome.set(jlinkJdk)
    roots.from(tasks.jar)
    roots.from(configurations.runtimeClasspath.get().incoming.artifactView { componentFilter { it is ProjectComponentIdentifier } }.files)
    libraries.from(tasks.jar, configurations.runtimeClasspath)
    extraModules.set(listOf("jdk.charsets", "jdk.unsupported"))
    modulesFile.set(releaseDir.file("jlink-modules.txt"))
    runtime.set(layout.buildDirectory.dir("release/runtime-" + os.releaseName.lowercase()))
}

fun releaseZip(name: String, platform: String, otherLauncher: String?, runtime: TaskProvider<JlinkRuntime>?) = tasks.register<Zip>(name) {
    group = "distribution"
    description = "Builds cbomatic-<version>-$platform.zip (A.17)."
    destinationDirectory.set(layout.buildDirectory.dir("distributions"))
    val folder = "cbomatic-$toolVersion-$platform"
    archiveFileName.set("$folder.zip")
    into(folder) {
        with(distributions.main.get().contents)
        otherLauncher?.let { exclude(it) }
        runtime?.let { linked -> from(linked) { into("runtime") } }
    }
    // Archives get fixed permissions; these must stay executable (jspawnhelper starts the child JVM on Linux).
    val programs = Regex("[^/]+/runtime/(bin/[^/]+|lib/jspawnhelper|lib/jexec)")
    eachFile { if (programs.matches(path)) permissions { unix("rwxr-xr-x") } }
}

val distZipWindows = releaseZip("distZipWindows", "windows-x64", otherLauncher = "bin/cbomatic", runtime = jlinkRuntime(ReleaseOs.WINDOWS))
val distZipLinux = releaseZip("distZipLinux", "linux-x64", otherLauncher = "bin/cbomatic.bat", runtime = jlinkRuntime(ReleaseOs.LINUX))
val distZipJvm = releaseZip("distZipJvm", "jvm", otherLauncher = null, runtime = null)

val installDir = layout.buildDirectory.dir("install/cbomatic")

// The architecture test reads the sources of every shipped module.
tasks.withType<Test>().configureEach {
    inputs.files(fileTree(rootDir) { include("api/src/**", "engine/src/**", "analyzers/src/**", "outputs/src/**", "cli/src/**", "proto/src/**", "*/build.gradle.kts") })
        .withPropertyName("architectureSources").withPathSensitivity(PathSensitivity.RELATIVE)
    inputs.files(fileTree(rootDir) { include(".github/workflows/*.yml") }).withPropertyName("workflows").withPathSensitivity(PathSensitivity.RELATIVE)
    // DocsWordingTest reads the public texts, ReadmeExamplesTest runs the README's PowerShell blocks (REL03), SamplesTest reads
    // the published samples (REL04), DocsWordingLaunchTest the GitHub forms (REL05), GuideTemplatesTest the field names (JAN02).
    inputs.files(fileTree(rootDir) { include("*.md", "NOTICE", "docs/**", "spikes/results/M0-13-fields.yaml", "ci/**", "release/*", "examples/**", "samples/**", "corpus/fdroid.csv", ".github/*_TEMPLATE/*.yml") })
        .withPropertyName("publicTexts").withPathSensitivity(PathSensitivity.RELATIVE)
    // FixturesLockTest and CasesUniqueTest read the prebuilt fixtures (A.11).
    inputs.files(fileTree(rootDir) { include("fixtures/bin/**", "fixtures/fixtures.lock", "fixtures/expected/**", "fixtures/crypto-zoo/CASES.md") })
        .withPropertyName("zooFixtures").withPathSensitivity(PathSensitivity.RELATIVE)
    // EndToEndSmokeTest runs the installed launcher (bin/cbomatic[.bat]) on a zoo fixture (P20).
    dependsOn(tasks.installDist)
    inputs.dir(installDir).withPropertyName("install").withPathSensitivity(PathSensitivity.RELATIVE)
    val install = installDir.get().asFile.absolutePath
    doFirst { systemProperty("cbomatic.install", install) }
    // No test needs the network (§11.1): a proxy on a closed port makes every HTTP(S) request fail at once.
    systemProperty("java.net.useSystemProxies", "false")
    for (scheme in listOf("http", "https")) {
        systemProperty("$scheme.proxyHost", "127.0.0.1")
        systemProperty("$scheme.proxyPort", "9")
    }
    systemProperty("http.nonProxyHosts", "")
    // The golden and determinism diffs must be readable in the console and the CI log (A.18), not only in the HTML report.
    testLogging {
        exceptionFormat = TestExceptionFormat.FULL
        showStackTraces = false
    }
}

// The zoo test (T02, DESIGN A.11) is tagged "zoo" and runs as its own task `zooTest`, which `check` depends on (FIX05,
// coordinator decision on the FIX04 open question; owner decision T02 had kept it out). `test` still excludes it.
// The goldens (A.18) are compared here; only ./gradlew test -PupdateGoldens rewrites cli/src/test/resources/golden/.
val updateGoldens: Boolean = providers.gradleProperty("updateGoldens").map { it != "false" }.getOrElse(false)
tasks.test {
    maxHeapSize = "2g" // a killed child can leave a large CBOM that the tests parse; how large depends on the machine
    useJUnitPlatform { excludeTags("zoo", "determinism", "distribution") }
    systemProperty("cbomatic.updateGoldens", updateGoldens)
    if (updateGoldens) outputs.upToDateWhen { false }
    releaseZipProperty("cbomatic.dist.jvm", distZipJvm)
}

/** Builds [zip] before this test task and tells the tests where it is; a [prebuilt] zip (path from the root) replaces it. */
fun Test.releaseZipProperty(name: String, zip: TaskProvider<Zip>, prebuilt: String? = null) {
    val file: Provider<File> = prebuilt?.let { path -> providers.provider { rootDir.resolve(path) } } ?: zip.flatMap { it.archiveFile }.map { it.asFile }
    inputs.files(prebuilt?.let { rootDir.resolve(it) } ?: zip).withPropertyName(name).withPathSensitivity(PathSensitivity.NAME_ONLY)
    systemProperty("cbomatic.dist.version", toolVersion)
    doFirst { systemProperty(name, file.get().path) }
}

// ./gradlew :cli:distributionTest -PjlinkJdk=<Temurin 25 JDK> (§10 #15, A.17): unzips the release zips and runs them with
// the bundled runtime, on Java 17 and, on Windows, from a long path. Not part of `check`, which works without that JDK.
tasks.register<Test>("distributionTest") {
    description = "Runs the unzipped release archives: bundled runtime without Java on the machine, Java 17, long path (A.17)."
    group = "verification"
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    useJUnitPlatform { includeTags("distribution") }
    maxParallelForks = 2 // the classes are independent and each scan is mostly start-up time
    val windows = providers.systemProperty("os.name").get().startsWith("Windows")
    // -PreleaseZip=<file>: test this OS zip (the release workflow's artefact) instead of building one.
    releaseZipProperty("cbomatic.dist.os", if (windows) distZipWindows else distZipLinux, providers.gradleProperty("releaseZip").orNull)
    releaseZipProperty("cbomatic.dist.jvm", distZipJvm)
    val java17 = javaToolchains.launcherFor { languageVersion.set(JavaLanguageVersion.of(17)) }
    doFirst { systemProperty("cbomatic.dist.java17", java17.get().metadata.installationPath.asFile.path) }
}

// ./gradlew :cli:determinismTest (A.18 determinism row, §8.10 rule 8). The test JVM, and so the scan's child JVM (same
// `java` binary), is the oldest supported Java on Windows and the newest one elsewhere. The test itself adds the hostile
// flags to the child, whose own flags would win otherwise; here the parent gets the same language and time zone.
tasks.register<Test>("determinismTest") {
    description = "Scans the Kotlin zoo APK and AAB with --jobs 1 and --jobs 4 under a hostile locale, time zone and charset (A.18)."
    group = "verification"
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    useJUnitPlatform { includeTags("determinism") }
    val windows = providers.systemProperty("os.name").get().startsWith("Windows")
    javaLauncher.set(javaToolchains.launcherFor { languageVersion.set(JavaLanguageVersion.of(if (windows) 17 else 25)) })
    systemProperty("user.language", "tr")
    systemProperty("user.timezone", "Asia/Kolkata")
}

// ./gradlew zooTest [-PzooDir=fixtures/build/out]: the A.11 weekly job passes freshly built artefacts with -PzooDir.
tasks.register<Test>("zooTest") {
    description = "Scans every zoo artefact and checks it against fixtures/expected (A.11); writes build/reports/zoo/recall.csv."
    group = "verification"
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    useJUnitPlatform { includeTags("zoo") }
    val zooDir = providers.gradleProperty("zooDir").map { rootDir.resolve(it).absolutePath }
    val report = rootProject.layout.buildDirectory.file("reports/zoo/recall.csv")
    inputs.property("zooDir", providers.gradleProperty("zooDir").orElse("fixtures/bin"))
    outputs.file(report).withPropertyName("recall")
    doFirst {
        zooDir.orNull?.let { systemProperty("cbomatic.zoo.dir", it) }
        systemProperty("cbomatic.zoo.report", report.get().asFile.absolutePath)
    }
    // Per-field recall (FIX04), written by ZooTest next to recall.csv; printed also when an artefact fails.
    val summary = rootProject.layout.buildDirectory.file("reports/zoo/recall-summary.txt")
    outputs.file(summary).withPropertyName("recallSummary")
    finalizedBy("zooRecallSummary")
}

tasks.named("check") { dependsOn("zooTest") }

tasks.register("zooRecallSummary") {
    description = "Prints the per-field recall of the last zooTest run."
    val summary = rootProject.layout.buildDirectory.file("reports/zoo/recall-summary.txt")
    doLast {
        val f = summary.get().asFile
        if (f.isFile) logger.lifecycle(f.readText(Charsets.UTF_8)) else logger.lifecycle("no recall summary: $f")
    }
}
