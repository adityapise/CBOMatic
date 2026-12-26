package dev.cbomatic.analyzers.tls

import dev.cbomatic.api.TlsContextNames

/**
 * Explicit old protocol versions (§5.3 `SSLContext.getInstance` names, A.16 "SSLContext names", M0-10 F15; owner
 * decision 19 Dec 2026: §5.3 / A.16 win over the older "SSL never fires" text).
 *
 * For a context name, on every device level from `minSdk` up where the name is registered, take the lowest protocol it
 * enables. That level counts when this protocol is below TLS 1.2 and either the name itself is a versioned name below
 * TLS 1.2 (`SSLv3`, `TLSv1`, `TLSv1.1`: the developer asked for an old version, owner option b) or it is lower than
 * what the `TLS` context enables on the same level (`SSL` on API 24–25 = SSLv3). The result is the lowest such protocol
 * and the span of counting levels. So `TLSv1`/`TLSv1.1` count only with `minSdk` ≤ 34, `SSL`/`SSLv3` only with
 * `minSdk` ≤ 25, and `TLS`, `Default`, `TLSv1.2`, `TLSv1.3` never. A name registered on no level from `minSdk` up
 * (`SSLv3` with `minSdk` ≥ 26) gives only a note.
 *
 * A context name that counts also gets [Explicit.enabled]: every protocol it enables on the counting levels. The TLS
 * analyzer uses it as the finding's `versions`, so such a call is its own protocol asset (identity versions) and never
 * merges into the platform-default asset (owner decision 19 Dec 2026; zoo case 040 already expects
 * `TLSv1.1` → `[TLSv1, TLSv1.1, TLSv1.2]`).
 */
public class OldProtocols(private val names: TlsContextNames) {
    /**
     * [version] is the lowest explicit version; [scope] "applies on API 24–25 devices"; [enabled] the protocols a
     * context name enables on those levels, in [ORDER] (null for enabled-protocol lists, which carry their own).
     */
    public data class Explicit(val version: String, val scope: String?, val enabled: List<String>? = null)

    public sealed interface Result {
        public data class Old(val explicit: Explicit) : Result
        /** The name throws `NoSuchAlgorithmException` on every device the app supports. */
        public data class Unavailable(val note: String) : Result
        public data object None : Result
    }

    public fun forContextName(name: String, minSdk: Int?): Result {
        val entry = names.find(name) ?: return Result.None
        val base = names.find(BASE)
        val from = maxOf(minSdk ?: lowestApi(), lowestApi())
        val versionedOld = rank(entry.name).let { it in 0 until TLS12 }
        val hits = sortedMapOf<Int, Int>()
        val enabledOnHits = sortedSetOf<Int>()
        var registered = false
        for (api in from..maxOf(from, highestApi())) {
            val enabled = entry.at(api) ?: continue
            registered = true
            val low = enabled.minOf { rank(it) }
            val baseLow = base?.at(api)?.minOf { rank(it) } ?: low
            if (low in 0 until TLS12 && (versionedOld || low < baseLow)) {
                hits[api] = low
                enabled.map(::rank).filter { it >= 0 }.forEach { enabledOnHits += it }
            }
        }
        if (!registered) {
            val absent = entry.absentFrom ?: return Result.None
            return Result.Unavailable("throws NoSuchAlgorithmException on API $absent+")
        }
        if (hits.isEmpty()) return Result.None
        val first = hits.firstKey()
        val last = hits.lastKey()
        val scope = if (last >= highestApi() && entry.at(last + 1) != null) "applies on API $first+ devices" else "applies on API $first–$last devices"
        return Result.Old(Explicit(ORDER[hits.values.min()], scope, enabledOnHits.map { ORDER[it] }))
    }

    /** Lowest version below TLS 1.2 in an explicit protocol list (`setEnabledProtocols`); unknown names are ignored. */
    public fun forEnabled(versions: List<String>?): Explicit? =
        versions.orEmpty().map(::rank).filter { it in 0 until TLS12 }.minOrNull()?.let { Explicit(ORDER[it], null) }

    /** The open-ended last range covers every later level; one level past the highest bound is enough to see it. */
    private fun highestApi(): Int = names.names.flatMap { n -> n.enables.map { it.toApi ?: it.fromApi } }.maxOrNull()?.plus(1) ?: 0

    private fun lowestApi(): Int = names.names.flatMap { n -> n.enables.map { it.fromApi } }.minOrNull() ?: 0

    public companion object {
        private const val BASE = "TLS"
        public val ORDER: List<String> = listOf("SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")
        private val TLS12 = ORDER.indexOf("TLSv1.2")

        /** Position in [ORDER], case-insensitive; -1 for anything else (`SSL`, `TLS`, `runtime`, `SSLv2Hello`). */
        public fun rank(v: String): Int = ORDER.indexOfFirst { it.equals(v, ignoreCase = true) }
    }
}
