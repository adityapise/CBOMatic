plugins { `java-library` }
val shipped by configurations.creating
val tests by configurations.creating
dependencies {
    shipped(libs.dexlib2); shipped(libs.apksig); shipped(libs.protobuf.kotlin.lite); shipped(libs.arsclib)
    shipped(libs.bcprov); shipped(libs.bcpkix); shipped(libs.snakeyaml.engine); shipped(libs.kotlinx.serialization.json)
    shipped(libs.json.schema.validator) { exclude(group = "tools.jackson.dataformat", module = "jackson-dataformat-yaml"); exclude(group = "org.snakeyaml", module = "snakeyaml-engine") }
    shipped(libs.slf4j.nop); shipped(libs.clikt)
    tests(libs.smali); tests(libs.cyclonedx.core); tests(libs.jelf); tests(libs.commons.compress); tests(libs.jazzer.junit)
    tests(libs.konsist); tests(platform(libs.junit.bom)); tests(libs.junit.jupiter)
}
tasks.register("deps") {
    val s = shipped.incoming.resolutionResult.rootComponent; val t = tests.incoming.resolutionResult.rootComponent
    doLast {
        for ((n, r) in listOf("SHIPPED" to s, "TESTS" to t)) {
            println("== $n")
            val seen = sortedSetOf<String>()
            fun walk(c: org.gradle.api.artifacts.result.ResolvedComponentResult) {
                c.dependencies.filterIsInstance<org.gradle.api.artifacts.result.ResolvedDependencyResult>().forEach {
                    if (seen.add(it.selected.id.displayName)) walk(it.selected)
                }
            }
            walk(r.get()); seen.forEach { println(it) }
        }
    }
}
val both by configurations.creating { extendsFrom(shipped, tests) }
dependencies { implementation(libs.cyclonedx.core) }
tasks.register<JavaExec>("interop") {
    classpath = sourceSets.main.get().output + both
    mainClass.set("m008.Interop")
    args(file("../e13-schema/samples/valid-cryptography-full-1.7.json").path)
}
tasks.register("bothVersions") { val r = both.incoming.resolutionResult.rootComponent; doLast {
    fun w(c: org.gradle.api.artifacts.result.ResolvedComponentResult, s: MutableSet<String>) { c.dependencies.filterIsInstance<org.gradle.api.artifacts.result.ResolvedDependencyResult>().forEach { if (s.add(it.selected.id.displayName)) w(it.selected, s) } }
    val s = sortedSetOf<String>(); w(r.get(), s); s.filter { "networknt" in it || "jackson" in it }.forEach(::println) } }
