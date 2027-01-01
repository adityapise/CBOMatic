package dev.cbomatic.analyzers.library

import dev.cbomatic.api.AnalysisContext
import dev.cbomatic.api.Analyzer
import dev.cbomatic.api.AnalyzerDiagnostic
import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.FactKey
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.LibraryMetadata
import dev.cbomatic.api.Platform
import dev.cbomatic.api.ProductFacts
import dev.cbomatic.api.WorkUnit
import dev.cbomatic.api.wellFormed
import java.io.ByteArrayInputStream
import java.io.IOException
import java.util.Locale
import java.util.Properties
import java.util.SortedMap

/**
 * What an AAR or JAR says about itself, and the parts of it that are not checked: Maven data per jar, the package and
 * version of the text manifest, network settings the manifest asks of the host app, build-time files and native code of
 * other systems. No class is read here.
 */
public class LibraryAnalyzer : Analyzer {
    override val id: String = ID
    override val version: Int = 1
    override val platforms: Set<Platform> = setOf(Platform.ANDROID)
    override val requires: Set<FactKey<*>> = emptySet()
    override val produces: Set<FactKey<*>> = emptySet()

    override fun accepts(a: ArtifactView): Boolean = a.kind.isLibrary

    override fun units(a: ArtifactView, ctx: AnalysisContext): List<WorkUnit> {
        val entries = a.entries().filter { isManifest(it) || isPom(it) }
        return listOf(WorkUnit(id, UNIT, entries, entries.sumOf { minOf(it.size, MAX_XML) }))
    }

    override fun analyze(unit: WorkUnit, a: ArtifactView, ctx: AnalysisContext): AnalyzerResult {
        val signals = mutableListOf<CoverageSignal>()
        val diagnostics = mutableListOf<AnalyzerDiagnostic>()

        // Maven data: exactly one pom.properties names a jar; several (a shaded jar) name none.
        val poms = unit.entries.filter(::isPom).groupBy { it.container }.toSortedMap()
            .mapNotNull { (container, list) -> list.singleOrNull()?.let { pom(a, it) }?.let { container to it } }.toMap()
        // A shaded jar carries the Maven data of what it bundles: trust it for the library only if it fits the classes.
        val mainClasses = LibraryCode.mainClasses(a)
        // The file must carry the artifact's name too: a fat jar can hold one bundled pom, whose name and version are not its own.
        val main = poms[LibraryCode.mainJar(a)]?.takeIf { it.fits(mainClasses) && it.names(a.fileName) }
        // Two versions that disagree prove neither, so no version is taken from the file at all.
        val conflict = main?.contradicts(a.fileName) == true
        // The manifest has no name to match, so only a dotted version in the file name can speak against its version.
        val dottedInName = versionInName(a.fileName)?.takeIf { '.' in it }
        val classesByJar = a.entries().filter(LibraryCode::isClass).groupBy { it.container }

        var packageName: String? = null
        var versionName: String? = null
        var network = false
        unit.entries.firstOrNull(::isManifest)?.let { e ->
            val ok = read(a, e, MAX_XML)?.let { bytes ->
                TextXml.read(bytes) { r ->
                    when (r.localName) {
                        "manifest" -> {
                            packageName = TextXml.attribute(r, "package")?.wellFormed(MAX_NAME)
                            versionName = TextXml.attribute(r, "versionName")?.wellFormed(MAX_NAME)
                        }
                        "application" -> network = network || NETWORK_ATTRIBUTES.any { TextXml.attribute(r, it) != null }
                    }
                }
            } ?: false
            if (!ok) {
                diagnostics += AnalyzerDiagnostic(id, MANIFEST_UNREADABLE, DiagnosticStatus.FAILED, listOf(e.display))
                signals += CoverageSignal(MANIFEST_UNREADABLE, "the library's manifest could not be read", CoverageLevel.REDUCED, listOf(e.display))
            }
        }
        if (network) {
            signals += CoverageSignal(
                NETWORK, "the manifest sets network security or cleartext traffic for the app that uses this library; not checked",
                CoverageLevel.REDUCED, emptyList(),
            )
        }
        signals += notChecked(a)

        val metadata = LibraryMetadata(
            pomName = main?.name, pomVersion = main?.version?.takeUnless { conflict }, manifestPackage = packageName?.takeIf { it.isNotBlank() },
            manifestVersionName = versionName?.takeIf {
                !conflict && it.isNotBlank() && !it.startsWith("@") && (dottedInName == null || !differ(dottedInName, it))
            },
            jarNames = jarNames(
                a.entries().map { it.container.substringBefore("!/") }.filter { it.startsWith(LIBS) }.distinct(),
                poms.filter { (jar, pom) -> pom.fits(classesByJar[jar].orEmpty()) && pom.names(jar.substringAfterLast('/')) }.mapValues { it.value.name },
            ),
            ownLibraries = LibraryCode.ownLibraries(mainClasses, ctx.knowledge).map { it.name }.sorted(),
            // The purl names one artifact, so the classes must sit under the whole groupId, not only its first two parts.
            pomGroup = main?.takeIf { it.under(mainClasses) }?.group,
        )
        val product = ProductFacts(null, null, null, null, null, null, null, null, library = metadata)
        return AnalyzerResult(emptyList(), signals.sortedBy { it.code }, diagnostics, product = product)
    }

    /** Parts of the library that no analyzer reads, each said once. */
    private fun notChecked(a: ArtifactView): List<CoverageSignal> = buildList {
        val entries = a.entries()
        fun note(code: String, level: CoverageLevel?, text: String, list: List<EntryRef>) {
            if (list.isEmpty()) return
            val names = list.map { it.display }.sorted().distinct()
            add(CoverageSignal(code, "$text (${names.size} file(s), for example ${names.first()})", level, names.take(MAX_NAMES)))
        }
        val top = entries.filter { it.container.isEmpty() && a.kind == InputKind.AAR }
        note("LIB-JAR-SIGNATURE", null, "the JAR's own signature was not checked",
            entries.filter { a.kind == InputKind.JAR && it.container.isEmpty() && SIGNATURE.matches(it.path) })
        // Without classes of its own the library's code is missing from the file, even when `libs/` jars are read.
        if (a.kind == InputKind.AAR && LibraryCode.mainClasses(a).isEmpty()) {
            add(CoverageSignal("LIB-EMPTY-CLASSES-JAR", "classes.jar holds no classes; only the other parts of the library were read", null, emptyList()))
        }
        note("LIB-BUILD-FILES", null, "consumer rules, R.txt, lint.jar and api.jar are build files and were not checked as code",
            top.filter { it.path in BUILD_FILES })
        note("LIB-MULTI-RELEASE", null, "classes under META-INF/versions were not checked: Android does not use them",
            entries.filter { it.path.startsWith("META-INF/versions/") && it.path.endsWith(".class") })
        note("LIB-OTHER-NATIVE", CoverageLevel.REDUCED, "native libraries for desktop systems were not scanned",
            entries.filter { e -> DESKTOP_NATIVE.any { e.path.lowercase(Locale.ROOT).endsWith(it) } })
    }

    /**
     * The owner name of every bundled jar: its Maven name, else its file name without a trailing version, as a version
     * would change the component's bomRef with every release. Two jars never share a name: they keep their file names.
     */
    private fun jarNames(jars: List<String>, pomNames: Map<String, String>): SortedMap<String, String> {
        val full = jars.associateWith { it.removePrefix(LIBS) }
        var names = full.mapValues { (jar, file) ->
            val short = pomNames[jar] ?: file.replace(JAR_VERSION, "")
            if (short.isEmpty() || short.equals(".jar", ignoreCase = true)) file else short
        }
        while (true) {
            val twice = names.values.groupingBy { it.lowercase(Locale.ROOT) }.eachCount().filterValues { it > 1 }.keys
            val next = names.mapValues { (jar, name) -> if (name.lowercase(Locale.ROOT) in twice) full.getValue(jar) else name }
            if (next == names) return names.toSortedMap()
            names = next
        }
    }

    private class Pom(val group: String, val name: String, val version: String?) {
        /** True if most of [classes] sit in the package named by the first two segments of the groupId. */
        fun fits(classes: List<EntryRef>): Boolean = most(classes, 2)

        /** True if most of [classes] sit in the package named by the whole groupId. */
        fun under(classes: List<EntryRef>): Boolean = most(classes, Int.MAX_VALUE)

        /**
         * True if [fileName], without its extension, is the artifactId, the artifactId and a trailing version, or exactly
         * `<artifactId>-<version>` (a version such as `33.0.0-android` ends in a word).
         */
        fun names(fileName: String): Boolean {
            val jar = fileName.replace(EXTENSION, ".jar")
            val stem = jar.removeSuffix(".jar")
            return name == stem || name == jar.replace(JAR_VERSION, "").removeSuffix(".jar") || (version != null && stem == "$name-$version")
        }

        /** True if [fileName] ends in a version other than [version]. A number that is part of the artifactId is none. */
        fun contradicts(fileName: String): Boolean {
            val stem = fileName.replace(EXTENSION, "")
            if (version == null || stem == name || stem == "$name-$version") return false
            return versionInName(fileName)?.let { differ(it, version) } == true
        }

        private fun most(classes: List<EntryRef>, parts: Int): Boolean {
            val segments = group.split('.').filter { it.isNotEmpty() }.take(parts)
            if (segments.isEmpty()) return false
            val prefix = segments.joinToString("/", postfix = "/")
            return classes.count { it.path.startsWith(prefix) } * 2 > classes.size
        }
    }

    /** One pom.properties; null when it cannot be read or names no artifact. */
    private fun pom(a: ArtifactView, e: EntryRef): Pom? {
        val bytes = read(a, e, MAX_POM) ?: return null
        val p = Properties()
        try {
            p.load(ByteArrayInputStream(bytes))
        } catch (_: IllegalArgumentException) {
            return null // a damaged \\u escape
        }
        val name = p.getProperty("artifactId")?.trim()?.wellFormed(MAX_NAME)?.takeIf { it.isNotEmpty() } ?: return null
        val version = p.getProperty("version")?.trim()?.wellFormed(MAX_NAME)?.takeIf { it.isNotEmpty() }
        return Pom(p.getProperty("groupId")?.trim()?.wellFormed(MAX_NAME).orEmpty(), name, version)
    }

    private fun read(a: ArtifactView, e: EntryRef, max: Long): ByteArray? = if (e.size > max) {
        null
    } else {
        try {
            a.bytes(e, max)
        } catch (_: IOException) {
            null
        }
    }

    private fun isManifest(e: EntryRef): Boolean = e.container.isEmpty() && e.path == "AndroidManifest.xml"

    private fun isPom(e: EntryRef): Boolean = e.path.startsWith("META-INF/maven/") && e.path.endsWith("/pom.properties")

    public companion object {
        public const val ID: String = "library"
        public const val MANIFEST_UNREADABLE: String = "LIB-MANIFEST-UNREADABLE"
        public const val NETWORK: String = "LIB-NETWORK-SETTINGS"
        private const val UNIT = "library"
        private const val MAIN_JAR = "classes.jar"
        private const val LIBS = "libs/"

        /** A trailing `-4.12.0`, `-v2`, `-1.0.0-SNAPSHOT` or `-r09` before `.jar`; classifiers such as `-api` stay. */
        private val JAR_VERSION =
            Regex("(?i)[-_](v?[0-9]+(\\.[0-9]+)+([._-](SNAPSHOT|RELEASE|Final|GA|(RC|M|alpha|beta)[.-]?[0-9]*))*|[vr]?[0-9]+)(?=\\.jar$)")
        private val EXTENSION = Regex("(?i)\\.(aar|jar)$")
        private val RELEASE = Regex("(?i)-release(?=(\\.jar)?$)")
        private const val MAX_XML = 8L * 1024 * 1024
        private const val MAX_POM = 64L * 1024
        private const val MAX_NAME = 200
        private const val MAX_NAMES = 10
        private val SIGNATURE = Regex("^META-INF/[^/]+\\.(SF|RSA|DSA|EC)$")
        private val NETWORK_ATTRIBUTES = listOf("networkSecurityConfig", "usesCleartextTraffic")
        private val BUILD_FILES = setOf("proguard.txt", "R.txt", "lint.jar", "api.jar", "public.txt")
        private val DESKTOP_NATIVE = listOf(".dll", ".dylib", ".jnilib")

        /** The version at the end of a file name, without a trailing `-release`; null without one. */
        private fun versionInName(fileName: String): String? =
            JAR_VERSION.find(fileName.replace(EXTENSION, ".jar").replace(RELEASE, ""))?.groupValues?.get(1)

        /** Two versions, ignoring case, a leading `v` or `r` and a trailing `-release`. */
        private fun differ(one: String, other: String): Boolean {
            fun bare(v: String) = v.replace(RELEASE, "").let { if (it.firstOrNull()?.lowercaseChar() in setOf('v', 'r')) it.drop(1) else it }
            return !bare(one).equals(bare(other), ignoreCase = true)
        }
    }
}
