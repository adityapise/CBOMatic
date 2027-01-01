package dev.cbomatic.analyzers.dex

import dev.cbomatic.api.CodeLoader
import dev.cbomatic.api.LoaderSite

/** A loader call inside an outline helper; [helper] is its full method symbol, [methods] what this file alone names. */
public data class OpenLoader(val loader: CodeLoader, val helper: String, val methods: List<String>)

/** One caller of the outline method [helper]; [method] is null when the caller is not known. */
public data class OutlineCall(val helper: String, val method: String?, val inLibrary: Boolean)

/** A03e: joins every DEX file's open loader sites with the callers of their helpers in all of them. */
public object OutlineCallers {
    /**
     * [dex] with each open loader added to its file's sites. The callers are note-only sites when [allRead] (every DEX
     * file of the app was read), the helper class is defined once, and at least one caller was found, all of them in a
     * known library. Else the sites stay lowering, and the callers found outside libraries are named as well.
     */
    public fun join(dex: List<DexFacts>, allRead: Boolean): List<DexFacts> {
        if (dex.all { it.openLoaders.isEmpty() }) return dex
        val complete = allRead && dex.none { it.outlineCallsCut || it.offChain }
        val definitions = dex.flatMap { it.definedClasses }.groupingBy { it }.eachCount()
        val calls = dex.flatMap { f -> f.outlineCalls.map { f.entry to it } }.groupBy { it.second.helper }
        return dex.map { f ->
            if (f.openLoaders.isEmpty()) return@map f
            val joined = HashSet<LoaderSite>()
            for (open in f.openLoaders) {
                val found = calls[open.helper].orEmpty()
                val once = definitions[DexFactsBuilder.dotted(open.helper.substringBefore("->"))] == 1
                val known = complete && once && found.isNotEmpty() && found.all { it.second.inLibrary }
                if (!known) open.methods.forEach { joined += LoaderSite(f.entry, open.loader, it, false) }
                for ((entry, call) in found) {
                    if (call.method != null && (known || !call.inLibrary)) joined += LoaderSite(entry, open.loader, call.method, known)
                }
            }
            val added = joined - f.loaderSites.toSet()
            f.copy(
                loaderSites = DexFactsBuilder.listed(f.loaderSites + added),
                loaderSiteCount = f.loaderSiteCount + added.size,
                loaderNoteCount = f.loaderNoteCount + added.count { !it.lowersLevel },
            )
        }
    }
}
