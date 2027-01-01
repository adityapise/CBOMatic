package dev.cbomatic.engine.knowledge

import dev.cbomatic.api.CbomaticInternalException
import dev.cbomatic.api.DotnetStoreEntry
import dev.cbomatic.api.FrameworkData
import dev.cbomatic.api.HashAllowEntry
import dev.cbomatic.api.JsMarker
import dev.cbomatic.api.Knowledge
import dev.cbomatic.api.KnownLibrary
import dev.cbomatic.api.KnownProtector
import dev.cbomatic.api.NativeFingerprint
import dev.cbomatic.api.NativeFingerprints
import dev.cbomatic.api.RuleException
import dev.cbomatic.api.SigningBlocks
import dev.cbomatic.api.TlsContextNames
import dev.cbomatic.api.TlsEnabledRange
import dev.cbomatic.engine.config.SafeYaml
import dev.cbomatic.engine.config.YamlRuleException
import dev.cbomatic.engine.config.YamlValue
import java.util.Locale
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Loads the A.16 knowledge files from `cbomatic/knowledge/` strictly (P08 owner decision 1): [SafeYaml] rules, an
 * unknown or missing field is an error, every entry has a non-blank source and an allowed licence, and the
 * cross-field checks below hold. A broken bundled file is an internal error (`CBM-E000`).
 */
public object KnowledgeLoader {
    public const val LIBRARIES: String = "libraries.yaml"
    public const val PROTECTORS: String = "protectors.yaml"
    public const val HASH_ALLOWLIST: String = "hash-allowlist.yaml"
    public const val JS_MARKERS: String = "js-markers.yaml"
    public const val NATIVE_FINGERPRINTS: String = "native-fingerprints.yaml"
    public const val SIGNING_BLOCKS: String = "signing-blocks.yaml"
    public const val TLS_CONTEXT_NAMES: String = "tls-context-names.yaml"
    public const val FRAMEWORKS: String = "frameworks.yaml"
    public const val RULE_EXCEPTIONS: String = "rule-exceptions.yaml"
    public val FILES: List<String> = listOf(LIBRARIES, PROTECTORS, HASH_ALLOWLIST, JS_MARKERS, NATIVE_FINGERPRINTS, SIGNING_BLOCKS, TLS_CONTEXT_NAMES, FRAMEWORKS, RULE_EXCEPTIONS)
    private const val DIR = "cbomatic/knowledge/"

    /** Shipped data licences (conventions: Apache-2.0, BSD, MIT, CDLA-Permissive; `own` = our own observation). */
    public val LICENCES: Set<String> = setOf("own", "Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "CDLA-Permissive-2.0")

    private val json = Json { ignoreUnknownKeys = false; isLenient = false; coerceInputValues = false }
    private val NAME = Regex("^[a-z0-9]+(-[a-z0-9]+)*$")
    private val HEX_ID = Regex("^0x[0-9a-f]{1,8}$")
    private val HEX = Regex("^([0-9a-f]{2})+$")
    private val MAGIC = Regex("^[A-Za-z]{4}$")
    private val SIGNING_KINDS = setOf("signature", "non-signature")
    private val FINGERPRINT_ON = setOf(NativeFingerprint.ON_STRING, NativeFingerprint.ON_FILE_NAME)
    private val TLS_PROTOCOLS = setOf("SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")

    /** The files bundled in the engine jar. */
    public fun bundled(): Knowledge = load { name ->
        KnowledgeLoader::class.java.classLoader.getResourceAsStream(DIR + name)?.use { it.readBytes() } ?: bad(name, "$", "missing")
    }

    /** Loads every file through [read] (file name → bytes). */
    public fun load(read: (String) -> ByteArray): Knowledge {
        val libraries = parse(LIBRARIES, read(LIBRARIES), ListSerializer(KnownLibrary.serializer()))
        val protectors = parse(PROTECTORS, read(PROTECTORS), ListSerializer(KnownProtector.serializer()))
        val allow = parse(HASH_ALLOWLIST, read(HASH_ALLOWLIST), ListSerializer(HashAllowEntry.serializer()))
        val js = parse(JS_MARKERS, read(JS_MARKERS), ListSerializer(JsMarker.serializer()))
        val native = parse(NATIVE_FINGERPRINTS, read(NATIVE_FINGERPRINTS), NativeFingerprints.serializer())
        val signing = parse(SIGNING_BLOCKS, read(SIGNING_BLOCKS), SigningBlocks.serializer())
        val contexts = parse(TLS_CONTEXT_NAMES, read(TLS_CONTEXT_NAMES), TlsContextNames.serializer())
        val frameworks = parse(FRAMEWORKS, read(FRAMEWORKS), FrameworkData.serializer())
        val exceptions = parse(RULE_EXCEPTIONS, read(RULE_EXCEPTIONS), ListSerializer(RuleException.serializer()))
        exceptions.forEachIndexed { i, x ->
            provenance(RULE_EXCEPTIONS, "$[$i]", x.source, x.licence)
            if (x.rule.isBlank() || x.classPrefix.isBlank() || x.reason.isBlank()) bad(RULE_EXCEPTIONS, "$[$i]", "rule, classPrefix and reason must not be blank")
            if ('/' in x.classPrefix || x.classPrefix.startsWith("L") && x.classPrefix.endsWith(";")) bad(RULE_EXCEPTIONS, "$[$i].classPrefix", "must be a dotted class or package name")
        }
        checkLibraries(libraries)
        protectors.forEachIndexed { i, p ->
            provenance(PROTECTORS, "$[$i]", p.source, p.licence)
            prefixes(PROTECTORS, "$[$i].classPrefixes", p.classPrefixes)
        }
        unique(PROTECTORS, protectors.map { it.name })
        allow.forEachIndexed { i, a ->
            provenance(HASH_ALLOWLIST, "$[$i]", a.source, a.licence)
            if (a.classPrefix.isBlank() || a.reason.isBlank()) bad(HASH_ALLOWLIST, "$[$i]", "classPrefix and reason must not be blank")
        }
        js.forEachIndexed { i, m ->
            provenance(JS_MARKERS, "$[$i]", m.source, m.licence)
            if (m.markers.isEmpty() || m.markers.any { it.isBlank() }) bad(JS_MARKERS, "$[$i].markers", "needs non-blank markers")
            if (m.strings.any { g -> g.isEmpty() || g.any { it.isBlank() } }) {
                bad(JS_MARKERS, "$[$i].strings", "needs non-empty groups of non-blank strings")
            }
        }
        unique(JS_MARKERS, js.map { it.library })
        checkNative(native)
        checkSigning(signing)
        checkContexts(contexts)
        checkFrameworks(frameworks)
        return Knowledge(libraries, protectors, allow, js, native, signing, contexts, frameworks, exceptions)
    }

    /** Every rule names its source, has a marker or code entry, uses valid globs; the .NET store magics are 4 ASCII bytes. */
    private fun checkFrameworks(f: FrameworkData) {
        if (f.schemaVersion != 1) bad(FRAMEWORKS, "$.schemaVersion", "must be 1")
        f.frameworks.forEachIndexed { i, r ->
            val at = "$.frameworks[$i]"
            provenance(FRAMEWORKS, at, r.source, r.licence)
            if (!NAME.matches(r.name)) bad(FRAMEWORKS, "$at.name", "must be kebab-case")
            if (r.markers.isEmpty() && r.codeEntries.isEmpty()) bad(FRAMEWORKS, at, "needs markers or codeEntries")
            if (r.codeRequiresMarker && r.markers.isEmpty()) bad(FRAMEWORKS, "$at.codeRequiresMarker", "needs markers")
            if (r.labelRequiresMarker && r.markers.isEmpty()) bad(FRAMEWORKS, "$at.labelRequiresMarker", "needs markers")
            prefixes(FRAMEWORKS, "$at.classMarkers", r.classMarkers)
            (r.markers + r.codeEntries).forEach { glob(FRAMEWORKS, at, it) }
        }
        unique(FRAMEWORKS, f.frameworks.map { it.name })
        f.dotnetAssemblyStore?.let { s ->
            val at = "$.dotnetAssemblyStore"
            provenance(FRAMEWORKS, at, s.source, s.licence)
            listOf(s.magic, s.compressedMagic).forEach { m -> if (!MAGIC.matches(m)) bad(FRAMEWORKS, at, "magic must be 4 ASCII letters") }
            if (!HEX_ID.matches(s.elfPayloadOffset)) bad(FRAMEWORKS, "$at.elfPayloadOffset", "must be 0x + lower-case hex")
            if (s.entries.isEmpty()) bad(FRAMEWORKS, "$at.entries", "must not be empty")
            s.entries.forEachIndexed { i, e ->
                glob(FRAMEWORKS, "$at.entries[$i]", e.glob)
                if (e.container !in DotnetStoreEntry.CONTAINERS) bad(FRAMEWORKS, "$at.entries[$i].container", "unknown container")
            }
        }
    }

    /** Relative, no backslash, no empty folder, `**` only as a whole folder. */
    private fun glob(file: String, at: String, g: String) {
        val parts = g.split('/')
        if (g.isBlank() || g.startsWith("/") || '\\' in g || parts.any { it.isEmpty() || it == ".." || ("**" in it && it != "**") }) {
            bad(file, at, "bad glob '$g'")
        }
    }

    private fun <T> parse(file: String, bytes: ByteArray, serializer: KSerializer<T>): T {
        val tree = try {
            SafeYaml.load(bytes, file)
        } catch (e: YamlRuleException) {
            bad(file, e.path, e.message.orEmpty().removePrefix("${e.path}: "))
        }
        return try {
            json.decodeFromJsonElement(serializer, toJson(tree))
        } catch (e: SerializationException) {
            // Our own bundled file, never user input: the decoder's message names the field.
            bad(file, "$", e.message.orEmpty().lineSequence().first())
        } catch (e: IllegalArgumentException) {
            bad(file, "$", e.message.orEmpty().lineSequence().first())
        }
    }

    /** Scalars become strings (hex ids, versions), except YAML booleans and nulls. */
    private fun toJson(v: YamlValue): JsonElement = when (v) {
        is YamlValue.Scalar -> when (v.tag) {
            "bool" -> JsonPrimitive(v.text == "true")
            "null" -> JsonNull
            else -> JsonPrimitive(v.text)
        }
        is YamlValue.Seq -> JsonArray(v.items.map(::toJson))
        is YamlValue.Map -> JsonObject(v.entries.mapValues { toJson(it.value) })
    }

    private fun checkLibraries(libs: List<KnownLibrary>) {
        libs.forEachIndexed { i, l ->
            val at = "$[$i]"
            provenance(LIBRARIES, at, l.source, l.licence)
            if (!NAME.matches(l.name)) bad(LIBRARIES, "$at.name", "must be kebab-case")
            if (l.display.isBlank()) bad(LIBRARIES, "$at.display", "must not be blank")
            prefixes(LIBRARIES, "$at.packagePrefixes", l.packagePrefixes)
            val detects = l.packagePrefixes + l.nativeLibs + l.nativeMethods + l.providerNames + l.strings
            if (l.enabled && detects.isEmpty()) bad(LIBRARIES, at, "an enabled entry needs a detection field")
            if (detects.any { it.isBlank() }) bad(LIBRARIES, at, "blank detection value")
            l.version?.string?.let { regex(LIBRARIES, "$at.version.string", it, 1) }
            l.version?.constant?.let { if ('.' !in it.trim('.')) bad(LIBRARIES, "$at.version.constant", "must be <class>.<field>") }
        }
        unique(LIBRARIES, libs.map { it.name })
        // One provider name must point at one library.
        unique(LIBRARIES, libs.filter { it.enabled }.flatMap { it.providerNames })
    }

    private fun checkNative(n: NativeFingerprints) {
        n.fingerprints.forEachIndexed { i, f ->
            provenance(NATIVE_FINGERPRINTS, "$.fingerprints[$i]", f.source, f.licence)
            regex(NATIVE_FINGERPRINTS, "$.fingerprints[$i].regex", f.regex, f.version ?: 0)
            if (f.on !in FINGERPRINT_ON) bad(NATIVE_FINGERPRINTS, "$.fingerprints[$i].on", "must be string or fileName")
        }
        unique(NATIVE_FINGERPRINTS, n.fingerprints.map { it.name })
        n.pqcMarkers?.let { p ->
            provenance(NATIVE_FINGERPRINTS, "$.pqcMarkers", p.source, p.licence)
            if (p.derOidPrefixes.any { !HEX.matches(it) }) bad(NATIVE_FINGERPRINTS, "$.pqcMarkers.derOidPrefixes", "must be lower-case hex bytes")
            if ((p.strings + p.draftStrings).any { it.isBlank() }) bad(NATIVE_FINGERPRINTS, "$.pqcMarkers", "blank marker")
            unique(NATIVE_FINGERPRINTS, p.strings + p.draftStrings)
        }
    }

    private fun checkSigning(s: SigningBlocks) {
        if (s.schemaVersion != 1) bad(SIGNING_BLOCKS, "$.schemaVersion", "must be 1")
        s.blocks.forEachIndexed { i, b ->
            provenance(SIGNING_BLOCKS, "$.blocks[$i]", b.source, b.licence)
            if (!HEX_ID.matches(b.id)) bad(SIGNING_BLOCKS, "$.blocks[$i].id", "must be 0x + lower-case hex")
            if (b.kind !in SIGNING_KINDS) bad(SIGNING_BLOCKS, "$.blocks[$i].kind", "must be signature or non-signature")
        }
        s.v3Attributes.forEachIndexed { i, a ->
            provenance(SIGNING_BLOCKS, "$.v3Attributes[$i]", a.source, a.licence)
            if (!HEX_ID.matches(a.id)) bad(SIGNING_BLOCKS, "$.v3Attributes[$i].id", "must be 0x + lower-case hex")
        }
        s.signatureAlgorithms.forEachIndexed { i, a ->
            provenance(SIGNING_BLOCKS, "$.signatureAlgorithms[$i]", a.source, a.licence)
            if (!HEX_ID.matches(a.id)) bad(SIGNING_BLOCKS, "$.signatureAlgorithms[$i].id", "must be 0x + lower-case hex")
        }
        unique(SIGNING_BLOCKS, s.blocks.map { it.id } + s.v3Attributes.map { it.id })
        unique(SIGNING_BLOCKS, s.signatureAlgorithms.map { it.id })
    }

    /** Ranges parse, ascend without overlap, list known protocols only; `absentFrom` lies above every range. */
    private fun checkContexts(c: TlsContextNames) {
        if (c.schemaVersion != 1) bad(TLS_CONTEXT_NAMES, "$.schemaVersion", "must be 1")
        c.names.forEachIndexed { i, n ->
            val at = "$.names[$i]"
            provenance(TLS_CONTEXT_NAMES, at, n.source, n.licence)
            if (n.enables.isEmpty()) bad(TLS_CONTEXT_NAMES, "$at.enables", "must not be empty")
            var next = 0
            n.enables.forEachIndexed { k, r ->
                val rat = "$at.enables[$k]"
                if (!TlsEnabledRange.DEVICES.matches(r.devices)) bad(TLS_CONTEXT_NAMES, "$rat.devices", "must be N-M or N+")
                val to = r.toApi
                if (r.fromApi < next || (to != null && to < r.fromApi)) bad(TLS_CONTEXT_NAMES, "$rat.devices", "ranges must ascend without overlap")
                if (to == null && k != n.enables.lastIndex) bad(TLS_CONTEXT_NAMES, "$rat.devices", "only the last range may be open")
                next = (to ?: Int.MAX_VALUE - 1) + 1
                if (r.protocols.isEmpty() || r.protocols.any { it !in TLS_PROTOCOLS }) bad(TLS_CONTEXT_NAMES, "$rat.protocols", "unknown or empty protocol list")
            }
            n.absentFrom?.let { if (it < next) bad(TLS_CONTEXT_NAMES, "$at.absentFrom", "must lie above every range") }
        }
        unique(TLS_CONTEXT_NAMES, c.names.map { it.name.lowercase(Locale.ROOT) })
    }

    private fun provenance(file: String, at: String, source: String, licence: String) {
        if (source.isBlank()) bad(file, "$at.source", "must not be blank")
        if (licence !in LICENCES) bad(file, "$at.licence", "licence '$licence' is not allowed")
    }

    private fun prefixes(file: String, at: String, values: List<String>) {
        if (values.any { !it.endsWith(".") || it.length < 2 }) bad(file, at, "prefixes are dotted and end with '.'")
    }

    private fun regex(file: String, at: String, pattern: String, group: Int) {
        val r = try {
            Regex(pattern)
        } catch (e: IllegalArgumentException) {
            bad(file, at, "not a valid regex")
        }
        if (r.toPattern().matcher("").groupCount() < group) bad(file, at, "needs capture group $group")
    }

    private fun unique(file: String, values: List<String>) {
        val dup = values.groupingBy { it }.eachCount().filterValues { it > 1 }.keys.sorted()
        if (dup.isNotEmpty()) bad(file, "$", "duplicate ${dup.joinToString(", ")}")
    }

    private fun bad(file: String, at: String, why: String): Nothing = throw CbomaticInternalException("CBM-E000", "knowledge $file $at: $why")
}
