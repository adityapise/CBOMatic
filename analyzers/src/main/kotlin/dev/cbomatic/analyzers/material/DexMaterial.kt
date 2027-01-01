package dev.cbomatic.analyzers.material

import dev.cbomatic.analyzers.dex.CallSite
import dev.cbomatic.analyzers.dex.DexIndex
import dev.cbomatic.analyzers.dex.DexIndexer
import dev.cbomatic.analyzers.dex.InvokeKind
import dev.cbomatic.analyzers.dex.sinks.Attribution
import dev.cbomatic.analyzers.dex.sinks.SinkTable
import dev.cbomatic.api.AnalysisContext
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.Location
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.Usage

/**
 * Material in one DEX file (§5.5 rows "DEX string pool" and "DEX byte arrays", P14b):
 * - strings of at least 64 characters that are base64 or hex of a valid SPKI, PKCS#8, PKCS#1 RSA key or certificate,
 *   with or without PEM armour: `const-string` values, constant concatenations resolved by the constant tracker
 *   (string arguments of calls in tracked methods), static `String` constants and the rest of the string pool.
 *   MEDIUM; HIGH when the value flows in the same method into a §5.1.4 material sink (`X509EncodedKeySpec`,
 *   `PKCS8EncodedKeySpec`, `CertificateFactory.generateCertificate` over a `ByteArrayInputStream`), directly as bytes
 *   or through `android.util.Base64.decode` / `java.util.Base64.Decoder.decode`;
 * - byte arrays (`fill-array-data` payloads and constant byte arguments of material sinks) that are exactly one valid
 *   DER object of those shapes: HIGH. A 16/24/32-byte key flowing into `SecretKeySpec` is the sink rules' secret-key
 *   finding (FIND-HARDCODED-KEY, [dev.cbomatic.analyzers.dex.sinks.SinkRules]); no other byte array is reported.
 * Each value is reported once per method; a pool string no method uses is reported once, without a symbol.
 */
public class DexMaterial(private val ctx: AnalysisContext, private val index: DexIndex, private val usage: Usage) {
    private val scanner = MaterialScanner(ctx, MaterialAnalyzer.ID, index.entry, index.entry, usage)

    public val findings: List<RawFinding> get() = scanner.findings
    public val problems: List<String> get() = scanner.problems

    private class Candidate(val loc: Location, val confidence: Confidence)

    public fun scan(): DexMaterial {
        val methods = index.callSites.groupBy { it.location.symbol }
        val flows = mutableSetOf<Pair<String?, String>>()
        val bytes = sortedMapOf<String, Candidate>()
        for ((symbol, sites) in methods) sinkFlows(symbol, sites, flows, bytes)
        val textKeys = strings(flows)
        for (a in index.arrays.filter { it.elementWidth == 1 }) {
            val hex = a.values.joinToString("") { "%02x".format(it.toInt() and BYTE_MASK) }
            bytes.putIfAbsent(key(a.methodSymbol, hex), Candidate(Location(index.entry, a.methodSymbol, a.payloadOffset.toLong()), Confidence.HIGH))
        }
        for ((k, c) in bytes) {
            val b = hexBytes(k.substringAfter(KEY_SEPARATOR))
            val at = origin(c)
            if (startsWithPem(b)) {
                // PEM text turned into bytes (`pem.getBytes()`): scanned here only if the string itself was not.
                val text = String(b, Charsets.ISO_8859_1)
                if (key(c.loc.symbol, text) !in textKeys) scanner.scanText(text, at, MaterialScanner.CODE_SHAPES)
            } else if (!scanner.scanDer(b, at, MaterialScanner.CODE_SHAPES)) {
                b.fill(0)
            }
        }
        return this
    }

    /**
     * Material sinks in one method: their constant byte arguments become byte candidates (HIGH); a decoder call whose
     * result is the sink's byte argument puts its input string into [flows].
     */
    private fun sinkFlows(symbol: String?, sites: List<CallSite>, flows: MutableSet<Pair<String?, String>>, bytes: MutableMap<String, Candidate>) {
        val at = sites.associateBy { it.instructionIndex }
        fun bytesArg(s: CallSite, pos: Int) {
            when (val v = s.resolvedArgs.getOrNull(pos)) {
                is ArgValue.Const -> {
                    bytes.putIfAbsent(key(symbol, v.v), Candidate(s.location, Confidence.HIGH))
                    if (startsWithPem(hexBytes(v.v))) flows += symbol to String(hexBytes(v.v), Charsets.ISO_8859_1)
                }
                else -> {
                    val d = s.argOrigins.getOrNull(pos)?.let { at[it] } ?: return
                    if (d.ownerType in SinkTable.DECODERS && d.methodName == DECODE) decoderInput(d).forEach { flows += symbol to it }
                }
            }
        }
        for (s in sites) {
            when {
                s.methodName == INIT && (s.ownerType == SinkTable.X509_SPEC || s.ownerType == SinkTable.PKCS8_SPEC) && s.descriptor.startsWith("([B") -> bytesArg(s, 1)
                s.methodName == GENERATE_CERT && s.ownerType == SinkTable.CERT_FACTORY -> {
                    val stream = s.argOrigins.getOrNull(1)?.let { at[it] } ?: continue
                    if (stream.ownerType == SinkTable.BYTE_INPUT && stream.methodName == INIT) bytesArg(stream, 1)
                }
            }
        }
    }

    /** The string a decoder call decodes: its `String` argument, or the text of a constant `byte[]` argument. */
    private fun decoderInput(d: CallSite): List<String> {
        val pos = if (d.kind == InvokeKind.STATIC) 0 else 1
        val type = d.descriptor.substringAfter('(')
        return values(d.resolvedArgs.getOrNull(pos)).map { if (type.startsWith("[B")) String(hexBytes(it), Charsets.ISO_8859_1) else it }
    }

    /** Scans all string candidates, one per (method, value), pool strings without a use last; returns their keys. */
    private fun strings(flows: Set<Pair<String?, String>>): Set<String> {
        val seen = sortedMapOf<String, Candidate>()
        val used = mutableSetOf<String>()
        fun add(value: String, loc: Location) {
            if (value.length < DexIndexer.LONG_STRING) return
            used += value
            val conf = if ((loc.symbol to value) in flows) Confidence.HIGH else Confidence.MEDIUM
            seen.putIfAbsent(key(loc.symbol, value), Candidate(loc, conf))
        }
        index.longStrings.forEach { add(it.value, it.location) }
        for (s in index.callSites) {
            val types = params(s)
            types.forEachIndexed { i, t -> if (t == STRING || t == CHAR_SEQUENCE) values(s.resolvedArgs.getOrNull(i)).forEach { add(it, s.location) } }
        }
        index.staticConstants.filter { it.type == STRING }.forEach { add(it.value, Location(index.entry, "${it.classType}->${it.name}:${it.type}", null)) }
        index.strings.filter { it.length >= DexIndexer.LONG_STRING && it !in used }.forEach { seen.putIfAbsent(key(null, it), Candidate(Location(index.entry, null, null), Confidence.MEDIUM)) }
        for ((k, c) in seen) scanner.scanText(k.substringAfter(KEY_SEPARATOR), origin(c), MaterialScanner.CODE_SHAPES)
        return seen.keys
    }

    private fun origin(c: Candidate) = Origin(c.loc.symbol, c.loc.offset, c.confidence, Attribution.codeHint(c.loc.symbol))

    /** Positional parameter types of [s] (the receiver first for non-static calls), as in [CallSite.resolvedArgs]. */
    private fun params(s: CallSite): List<String> {
        val declared = PARAM_TYPE.findAll(s.descriptor.substringAfter('(').substringBefore(')')).map { it.value }.toList()
        return if (s.kind == InvokeKind.STATIC || s.kind == InvokeKind.CUSTOM) declared else listOf(s.ownerType) + declared
    }

    private fun values(v: ArgValue?): List<String> = when (v) {
        is ArgValue.Const -> listOf(v.v)
        is ArgValue.Possible -> v.values.map { it.v }
        else -> emptyList()
    }

    private companion object {
        const val INIT = "<init>"
        const val DECODE = "decode"
        const val GENERATE_CERT = "generateCertificate"
        const val STRING = "Ljava/lang/String;"
        const val CHAR_SEQUENCE = "Ljava/lang/CharSequence;"
        const val BYTE_MASK = 0xff
        const val HEX = 16

        /** Not in any DEX method symbol or base64/hex text: separates the method from the value in a sort key. */
        const val KEY_SEPARATOR = '\u0000'
        val PARAM_TYPE = Regex("\\[*(?:L[^;]+;|[ZBSCIJFDV])")
        val PEM_START = "-----BEGIN ".toByteArray(Charsets.US_ASCII)

        fun key(symbol: String?, value: String) = "${symbol.orEmpty()}$KEY_SEPARATOR$value"

        fun hexBytes(text: String): ByteArray {
            if (text.length % 2 != 0 || !text.all { Character.digit(it, HEX) >= 0 }) return ByteArray(0)
            return ByteArray(text.length / 2) { i -> ((Character.digit(text[2 * i], HEX) shl 4) or Character.digit(text[2 * i + 1], HEX)).toByte() }
        }

        fun startsWithPem(b: ByteArray): Boolean = b.size > PEM_START.size && PEM_START.indices.all { b[it] == PEM_START[it] }
    }
}
