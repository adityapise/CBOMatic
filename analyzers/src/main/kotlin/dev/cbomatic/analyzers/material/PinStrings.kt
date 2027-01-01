package dev.cbomatic.analyzers.material

import dev.cbomatic.api.Confidence
import dev.cbomatic.api.Location
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.PinFound
import dev.cbomatic.api.Usage

/** One OkHttp-style pin string in a text, at [offset] of that text. */
public data class PinString(val alg: String, val base64: String, val offset: Int)

/**
 * OkHttp `CertificatePinner` pin strings (§5.3 Pins): `sha256/` + 43 base64 characters + `=` and `sha1/` + 27 + `=`,
 * found in ELF read-only data and JS / Hermes bundles (§5.5, P14b). No boundary is required before the prefix: Hermes
 * string storage glues strings together. Hosts are not paired here and the pin-db lookup is P11b's work.
 */
public object PinStrings {
    private val PIN = Regex("(sha256)/([A-Za-z0-9+/]{43}=)|(sha1)/([A-Za-z0-9+/]{27}=)")

    /** Every pin string in [text], in text order. */
    public fun find(text: String): List<PinString> = PIN.findAll(text).map { m ->
        val g = m.groupValues
        if (g[1].isNotEmpty()) PinString(g[1], g[2], m.range.first) else PinString(g[3], g[4], m.range.first)
    }.toList()

    /**
     * One [PinFound] per distinct pin of one file, MEDIUM (no flow into a sink), at the offset paired with its first
     * occurrence; every pin of the file is one pin set (`<source>:<file>`), so the set size is the number of distinct pins.
     */
    public fun findings(pins: List<Pair<PinString, Long?>>, file: String, source: String, analyzer: String, hint: OwnerHint?): List<PinFound> {
        val distinct = pins.distinctBy { it.first.alg to it.first.base64 }
        return distinct.map { (p, offset) ->
            PinFound(Location(file, "$source pin", offset), hint, Usage.CONFIG, Confidence.MEDIUM, analyzer, p.alg, p.base64, emptyList(), source, null, "$source:$file", distinct.size)
        }
    }
}
