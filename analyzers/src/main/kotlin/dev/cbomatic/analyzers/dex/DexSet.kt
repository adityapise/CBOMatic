package dev.cbomatic.analyzers.dex

import dev.cbomatic.api.EntryRef

/**
 * The DEX set per APK, split or AAB module (§5.1.2, M0-07): the contiguous chain `classes.dex`, `classes2.dex`, …
 * as ART loads it (stops at the first missing number; `classes1.dex` is not in the chain). AAB modules keep their
 * chain under `dex/`. Every other `.dex` entry is off-chain (DYNAMIC_LOAD_CANDIDATE).
 */
public object DexSet {
    public data class Plan(val chain: List<EntryRef>, val offChain: List<EntryRef>)

    public fun plan(entries: List<EntryRef>): Plan {
        val chain = mutableListOf<EntryRef>()
        val off = mutableListOf<EntryRef>()
        for ((container, list) in entries.groupBy { it.container }.toSortedMap()) {
            val dir = if (container.endsWith("/")) "dex/" else ""
            val byPath = list.associateBy { it.path }
            val inChain = mutableSetOf<String>()
            var n = 1
            while (true) {
                val name = dir + if (n == 1) "classes.dex" else "classes$n.dex"
                val e = byPath[name] ?: break
                chain += e
                inChain += name
                n++
            }
            off += list.filter { it.path.endsWith(".dex", ignoreCase = true) && it.path !in inChain }
        }
        return Plan(chain, off.sortedWith(compareBy<EntryRef> { it.container }.thenBy { it.path }))
    }
}
