package dev.cbomatic.analyzers.tls

import dev.cbomatic.analyzers.manifest.AttrValue
import dev.cbomatic.analyzers.manifest.XmlElement
import java.time.LocalDate
import java.time.format.DateTimeParseException
import java.util.Base64
import java.util.Locale

/** One trust anchor: `system`, `user` or a raw resource ([rawId]); [overridePins] as written. */
public data class TrustAnchor(val src: String, val rawId: Int?, val overridePins: Boolean) {
    public companion object {
        public const val SYSTEM: String = "system"
        public const val USER: String = "user"
        public const val RAW: String = "raw"
    }
}

/** One `<pin digest="SHA-256">`; [base64] case kept. */
public data class NscPin(val base64: String)

/** A `<pin-set>`: SHA-256 pins only, [expiration] when it is a valid `yyyy-MM-dd` date. */
public data class NscPinSet(val expiration: LocalDate?, val pins: List<NscPin>)

/**
 * One effective configuration of an NSC file: `base-config` ([domains] empty) or one `domain-config` (nested ones
 * flattened), with every inherited value filled in. [element] is `base-config`, `domain-config[2]`, `domain-config[2]/
 * domain-config[1]`. Domains are lower-case; `includeSubdomains="true"` is written `**.example.com` (OkHttp form).
 */
public data class EffectiveConfig(
    val element: String,
    val domains: List<String>,
    val cleartextPermitted: Boolean,
    val anchors: List<TrustAnchor>,
    val pinSet: NscPinSet?,
) {
    /** `overridePins` counts only on user CAs (NSC-OVERRIDE-PINS, §7.3). */
    val overridePins: Boolean get() = anchors.any { it.src == TrustAnchor.USER && it.overridePins }
}

/** A parsed NSC file: effective configurations in document order, and codes for what was skipped. */
public data class NscDocument(val configs: List<EffectiveConfig>, val problems: List<String>) {
    /** Content without element names: two configurations of a resource are "the same" when this is equal. */
    public fun content(): List<Any?> = configs.map { listOf(it.domains, it.cleartextPermitted, it.anchors, it.pinSet) }
}

/**
 * Reads a `<network-security-config>` tree (§5.3; Android `XmlConfigSource` semantics): `cleartextTrafficPermitted`,
 * `<trust-anchors>` and `<pin-set>` are inherited from the parent `domain-config`, then `base-config`; `base-config` falls
 * back to the platform defaults. `<debug-overrides>` anchors are added to every configuration only when [debuggable].
 */
public class NscParser(
    private val defaultCleartext: Boolean,
    private val defaultAnchors: List<TrustAnchor>,
    private val debuggable: Boolean,
) {
    private val problems = mutableListOf<String>()

    public fun parse(root: XmlElement): NscDocument {
        problems.clear()
        if (root.name != ROOT) return NscDocument(emptyList(), listOf(NOT_NSC))
        val debug = if (debuggable) root.child("debug-overrides")?.child("trust-anchors")?.let(::anchors).orEmpty() else emptyList()
        val baseEl = root.child("base-config")
        val baseCleartext = baseEl?.let(::cleartext) ?: defaultCleartext
        val baseAnchors = baseEl?.child("trust-anchors")?.let(::anchors) ?: defaultAnchors
        val out = mutableListOf(EffectiveConfig("base-config", emptyList(), baseCleartext, merge(baseAnchors, debug), null))
        root.children("domain-config").forEachIndexed { i, d -> domain(d, "domain-config[${i + 1}]", baseCleartext, baseAnchors, null, debug, out, 1) }
        return NscDocument(out, problems.distinct().sorted())
    }

    private fun domain(
        e: XmlElement, path: String, parentCleartext: Boolean, parentAnchors: List<TrustAnchor>, parentPins: NscPinSet?,
        debug: List<TrustAnchor>, out: MutableList<EffectiveConfig>, depth: Int,
    ) {
        if (depth > MAX_DEPTH) {
            problems += DEPTH
            return
        }
        val clear = cleartext(e) ?: parentCleartext
        val anchors = e.child("trust-anchors")?.let(::anchors) ?: parentAnchors
        val pins = e.child("pin-set")?.let(::pinSet) ?: parentPins
        val domains = e.children("domain").mapNotNull { d ->
            val name = d.text.trim().lowercase(Locale.ROOT).takeIf { it.isNotEmpty() } ?: return@mapNotNull null.also { problems += EMPTY_DOMAIN }
            if (bool(d, "includeSubdomains") == true) "**.$name" else name
        }.sorted().distinct()
        out += EffectiveConfig(path, domains, clear, merge(anchors, debug), pins)
        e.children("domain-config").forEachIndexed { i, c -> domain(c, "$path/domain-config[${i + 1}]", clear, anchors, pins, debug, out, depth + 1) }
    }

    private fun merge(a: List<TrustAnchor>, debug: List<TrustAnchor>): List<TrustAnchor> =
        (a + debug).distinct().sortedWith(compareBy<TrustAnchor> { it.src }.thenBy { it.rawId ?: 0 }.thenBy { it.overridePins })

    private fun cleartext(e: XmlElement): Boolean? = bool(e, "cleartextTrafficPermitted")

    private fun anchors(e: XmlElement): List<TrustAnchor> = e.children("certificates").mapNotNull { c ->
        val override = bool(c, "overridePins") == true
        when (val v = c.plainAttr("src")?.value) {
            is AttrValue.Str -> when (v.value) {
                TrustAnchor.SYSTEM, TrustAnchor.USER -> TrustAnchor(v.value, null, override)
                else -> null.also { problems += BAD_SRC }
            }
            is AttrValue.Ref -> TrustAnchor(TrustAnchor.RAW, v.id, override)
            else -> null.also { problems += BAD_SRC }
        }
    }

    private fun pinSet(e: XmlElement): NscPinSet {
        val expiration = e.plainAttr("expiration")?.let { a ->
            val text = (a.value as? AttrValue.Str)?.value
            try {
                text?.let { LocalDate.parse(it) }
            } catch (_: DateTimeParseException) {
                null
            } ?: null.also { problems += BAD_EXPIRATION }
        }
        val pins = e.children("pin").mapNotNull { p ->
            val digest = (p.plainAttr("digest")?.value as? AttrValue.Str)?.value
            // Android accepts only SHA-256 (§5.3); anything else is skipped, as the platform does.
            if (digest != "SHA-256") return@mapNotNull null.also { problems += PIN_DIGEST }
            val b64 = p.text.trim()
            if (!validSha256(b64)) return@mapNotNull null.also { problems += PIN_BAD }
            NscPin(b64)
        }.distinct()
        return NscPinSet(expiration, pins)
    }

    private fun bool(e: XmlElement, name: String): Boolean? = when (val v = e.plainAttr(name)?.value) {
        is AttrValue.Bool -> v.value
        is AttrValue.Str -> v.value.lowercase(Locale.ROOT).toBooleanStrictOrNull()
        else -> null
    }

    public companion object {
        public const val ROOT: String = "network-security-config"
        public const val NOT_NSC: String = "NSC-NOT-NSC"
        public const val DEPTH: String = "NSC-DEPTH"
        public const val EMPTY_DOMAIN: String = "NSC-EMPTY-DOMAIN"
        public const val BAD_SRC: String = "NSC-BAD-SRC"
        public const val BAD_EXPIRATION: String = "NSC-BAD-EXPIRATION"
        public const val PIN_DIGEST: String = "NSC-PIN-DIGEST"
        public const val PIN_BAD: String = "NSC-PIN-BAD"
        private const val MAX_DEPTH = 64
        private const val SHA256_BYTES = 32

        /** 44 base64 characters that decode to 32 bytes. */
        public fun validSha256(b64: String): Boolean = b64.length == 44 && try {
            Base64.getDecoder().decode(b64).size == SHA256_BYTES
        } catch (_: IllegalArgumentException) {
            false
        }
    }
}
