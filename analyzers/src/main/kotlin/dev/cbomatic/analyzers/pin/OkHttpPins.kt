package dev.cbomatic.analyzers.pin

import dev.cbomatic.analyzers.dex.DexIndex
import dev.cbomatic.analyzers.dex.StringUse
import dev.cbomatic.analyzers.dex.sinks.Attribution
import dev.cbomatic.analyzers.material.PinString
import dev.cbomatic.analyzers.material.PinStrings
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.Location
import dev.cbomatic.api.PinFound
import dev.cbomatic.api.Usage

/**
 * OkHttp `CertificatePinner` pins in one DEX file (§5.3 Pins, P11b). OkHttp may be renamed by R8, so pins are found by
 * their text (`sha256/` + 43 base64 + `=`, `sha1/` + 27 + `=`), not by the API:
 * - in a method, every pin `const-string` is paired with the host pattern (`example.com`, `*.example.com`,
 *   `**.example.com`) loaded nearest before it, else the next string after the pins if that is a host pattern, as `CertificatePinner.Builder.add(pattern,
 *   pins…)` compiles. One pin set per (method, host pattern). HIGH when the method calls a builder-shaped
 *   `(String, String[])` method returning its own type (`add`, renamed or not), else MEDIUM;
 * - any other pin in the string pool (static constants, unused strings): MEDIUM, no hosts, one pin set per file.
 */
public object OkHttpPins {
    public const val SOURCE: String = "okhttp"

    /** A host pattern as OkHttp accepts it, lower case, with a letter-only last label (not a class or file name). */
    private val HOST = Regex("^(\\*\\*?\\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}$")
    private const val ADD_PARAMS = "(Ljava/lang/String;[Ljava/lang/String;)"

    internal fun isHostPattern(s: String): Boolean = HOST.matches(s)

    public fun scan(index: DexIndex, usage: Usage, analyzer: String): List<PinFound> {
        val out = mutableListOf<PinFound>()
        val builderMethods = index.callSites.filter { it.descriptor == ADD_PARAMS + it.ownerType }.mapNotNull { it.location.symbol }.toSet()
        val inMethods = mutableSetOf<String>()
        for ((symbol, uses) in index.pinMethodStrings.groupBy { it.location.symbol }) {
            val confidence = if (symbol in builderMethods) Confidence.HIGH else Confidence.MEDIUM
            val paired = pair(uses)
            uses.forEach { u -> PinStrings.find(u.value).forEach { inMethods += it.base64 } }
            for ((host, pins) in paired.groupBy({ it.second }, { it.first }).toSortedMap(nullsFirst())) {
                val distinct = pins.distinctBy { it.second.alg to it.second.base64 }
                val setId = "$SOURCE:${index.entry}:${symbol.orEmpty()}" + (host?.let { "|$it" } ?: "")
                distinct.forEach { (use, pin) ->
                    out += PinFound(
                        Location(use.location.file, symbol, use.location.offset), Attribution.codeHint(symbol), usage, confidence, analyzer,
                        pin.alg, pin.base64, listOfNotNull(host), SOURCE, null, setId, distinct.size,
                    )
                }
            }
        }
        val pool = index.strings.flatMap { PinStrings.find(it) }.filter { it.base64 !in inMethods }.distinctBy { it.alg to it.base64 }
        pool.forEach { p ->
            out += PinFound(Location(index.entry, null, null), null, usage, Confidence.MEDIUM, analyzer, p.alg, p.base64, emptyList(), SOURCE, null, "$SOURCE:${index.entry}", pool.size)
        }
        return out
    }

    /**
     * Every pin of one method's strings (file order) with the host pattern it belongs to, or null. A host after the pin
     * counts only when it is the next string after the pins (FIX04: R8 can inline `add` and drop the pattern; a later
     * file name such as `demo.db` is not the pin's host).
     */
    private fun pair(uses: List<StringUse>): List<Pair<Pair<StringUse, PinString>, String?>> {
        val hosts = uses.withIndex().filter { isHostPattern(it.value.value) }
        return uses.withIndex().flatMap { (i, u) ->
            val next = uses.withIndex().firstOrNull { it.index > i && PinStrings.find(it.value.value).isEmpty() }
            val after = next?.takeIf { isHostPattern(it.value.value) }?.value?.value
            val host = hosts.lastOrNull { it.index < i }?.value?.value ?: after
            PinStrings.find(u.value).map { (u to it) to host }
        }
    }
}
