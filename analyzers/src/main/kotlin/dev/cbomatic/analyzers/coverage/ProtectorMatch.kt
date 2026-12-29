package dev.cbomatic.analyzers.coverage

import dev.cbomatic.analyzers.dex.DexFacts
import dev.cbomatic.analyzers.tls.TlsStacks
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.KnownProtector
import dev.cbomatic.api.PathGlob

/**
 * Named protectors (A.16 `protectors.yaml`, §5.7): a rule matches by a native library file name, a class prefix in any
 * DEX file, an asset path glob or a marker string in a DEX string pool. A match only adds a name; the generic signals
 * drive the level, and v0.1 works with an empty list.
 */
public object ProtectorMatch {
    public fun names(protectors: List<KnownProtector>, entries: List<EntryRef>, dex: List<DexFacts>): List<String> {
        val libNames = entries.filter { it.path.startsWith("lib/") && it.path.endsWith(".so") }.map { it.path.substringAfterLast('/') }
        val classes = dex.flatMap { it.definedClasses }
        val strings = dex.flatMap { it.protectorStrings }.toSet()
        return protectors.filter { p ->
            val libs = p.nativeLibs.map(TlsStacks::glob)
            val assets = p.assetPatterns.map(::PathGlob)
            libNames.any { n -> libs.any { it.matches(n) } } ||
                p.classPrefixes.any { prefix -> classes.any { it.startsWith(prefix) } } ||
                entries.any { e -> assets.any { it.matches(e.path) } } ||
                p.strings.any { it in strings }
        }.map { it.name }.sorted().distinct()
    }
}
