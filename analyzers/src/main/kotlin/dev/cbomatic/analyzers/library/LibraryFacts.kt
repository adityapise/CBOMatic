package dev.cbomatic.analyzers.library

import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.CertificateFound
import dev.cbomatic.api.CodeFinding
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.FactKey
import dev.cbomatic.api.InputFact
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.Knowledge
import dev.cbomatic.api.KnownLibrary
import dev.cbomatic.api.KeyTemplateFound
import dev.cbomatic.api.LibraryFound
import dev.cbomatic.api.Location
import dev.cbomatic.api.PinFound
import dev.cbomatic.api.PrivateKeyFound
import dev.cbomatic.api.ProtocolConfigFound
import dev.cbomatic.api.PublicKeyFound
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.SecretKeyFound

/** The class files of one jar of a library: how many bytes there are and how many of them were analysed. */
public data class LibraryJar(val container: String, val analysedBytes: Long)

/** What the class pass of a library published: analysed bytes per jar and, per DEX type, the class entry it came from. */
public data class LibraryFacts(val jars: List<LibraryJar>, val classes: Map<String, String>) {
    public companion object {
        public val KEY: FactKey<LibraryFacts> = FactKey("libraryFacts", LibraryFacts::class)
    }
}

/** Which entries of an AAR or JAR are class files, and where a finding in the in-memory DEX really comes from. */
public object LibraryCode {
    /** The same class files that ingest lists: no multi-release copy (Android does not use them) and no module descriptor. */
    public fun isClass(e: EntryRef): Boolean = e.path.endsWith(".class") && !e.path.startsWith("META-INF/versions/") &&
        e.path.substringAfterLast('/') != "module-info.class"

    /** The container of the library's own classes: `classes.jar` of an AAR, the JAR itself. */
    public fun mainJar(a: ArtifactView): String = if (a.kind == InputKind.AAR) "classes.jar" else ""

    /** The class files of the main jar. */
    public fun mainClasses(a: ArtifactView): List<EntryRef> {
        val jar = mainJar(a)
        return a.entries().filter { it.container == jar && isClass(it) }
    }

    /**
     * The known libraries that all of [mainClasses] belong to: the scanned file is that library itself. One class of
     * another package makes it a file that bundles the library, whatever the shares are.
     */
    public fun ownLibraries(mainClasses: List<EntryRef>, knowledge: Knowledge): List<KnownLibrary> =
        knowledge.enabledLibraries.filter { lib ->
            val prefixes = lib.packagePrefixes.map { it.trimEnd('.').replace('.', '/') + "/" }
            mainClasses.isNotEmpty() && mainClasses.all { e -> prefixes.any { e.path.startsWith(it) } }
        }

    /**
     * [f] with the class entry it was found in instead of the made-up `classes.dex`, and no offset: an offset in the DEX
     * that D8 made means nothing in the library file. A finding without a class keeps [fallback].
     */
    public fun relocate(f: RawFinding, classes: Map<String, String>, fallback: String = f.loc.file): RawFinding {
        val type = f.loc.symbol?.substringBefore("->")
        val loc = Location(type?.let { classes[it] } ?: fallback, f.loc.symbol, null)
        return when (f) {
            is AlgorithmUse -> f.copy(loc = loc)
            is CertificateFound -> f.copy(loc = loc)
            is PublicKeyFound -> f.copy(loc = loc)
            is PrivateKeyFound -> f.copy(loc = loc)
            is SecretKeyFound -> f.copy(loc = loc)
            is KeyTemplateFound -> f.copy(loc = loc)
            is PinFound -> f.copy(loc = loc)
            is ProtocolConfigFound -> f.copy(loc = loc)
            is CodeFinding -> f.copy(loc = loc)
            is LibraryFound -> f.copy(loc = loc)
            is InputFact -> f.copy(loc = loc)
        }
    }
}
