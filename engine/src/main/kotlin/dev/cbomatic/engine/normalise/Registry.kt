package dev.cbomatic.engine.normalise

import dev.cbomatic.api.CbomaticInternalException
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json

/** One name pattern of a family in `cryptography-defs.json`, e.g. `AES[-(128|192|256)][-(GCM|CCM)]…` for `ae`. */
@Serializable
public data class RegistryVariant(val pattern: String, val primitive: String)

/** One algorithm family of `cryptography-defs.json`; [inFamilyEnum] is false for the few the schema enum lacks. */
@Serializable
public data class RegistryFamily(val family: String, val inFamilyEnum: Boolean, val variants: List<RegistryVariant>)

/** The CycloneDX 1.7.2 enums the normaliser writes into (A.14). */
@Serializable
public data class RegistryEnums(
    val algorithmFamily: List<String>,
    val cryptoFunctions: List<String>,
    val ellipticCurve: List<String>,
    val mode: List<String>,
    val padding: List<String>,
    val primitive: List<String>,
)

/** Where the generated table came from. */
@Serializable
public data class RegistrySource(val tag: String, val commit: String, val sha256: Map<String, String>)

/**
 * The generated `cbomatic/registry/algorithms.json` (A.13): built by `:tools:generateRegistry` from the vendored
 * CycloneDX 1.7.2 `cryptography-defs.json` and schemas, checked in, never edited by hand.
 */
@Serializable
public data class Registry(
    val source: RegistrySource,
    val lastUpdated: String,
    val enums: RegistryEnums,
    val families: List<RegistryFamily>,
) {
    private val byName: Map<String, RegistryFamily> by lazy { families.associateBy { it.family } }
    private val regexes: Map<String, List<Regex>> by lazy {
        families.associate { f -> f.family to f.variants.map { patternRegex(it.pattern) } }
    }

    /** The family named exactly [family], or null. */
    public fun family(family: String): RegistryFamily? = byName[family]

    /** True if [name] matches one of the name patterns of [family] (case-sensitive, as the registry spells it). */
    public fun nameMatches(family: String, name: String): Boolean = regexes[family].orEmpty().any { it.matches(name) }

    public companion object {
        public const val RESOURCE: String = "/cbomatic/registry/algorithms.json"
        private val json = Json { ignoreUnknownKeys = false }

        /** The bundled table. A missing or broken bundled file is a bug: `CBM-E000`. */
        public fun bundled(): Registry {
            val bytes = Registry::class.java.getResourceAsStream(RESOURCE)?.use { it.readBytes() }
                ?: throw CbomaticInternalException("CBM-E000", "registry table missing")
            return try {
                json.decodeFromString(serializer(), bytes.toString(Charsets.UTF_8))
            } catch (_: SerializationException) {
                throw CbomaticInternalException("CBM-E000", "registry table unreadable")
            } catch (_: IllegalArgumentException) {
                throw CbomaticInternalException("CBM-E000", "registry table unreadable")
            }
        }

        /**
         * Turns a `cryptography-defs.json` pattern into a regular expression: `[x]` is optional, `(a|b)` a choice,
         * `{name}` any non-empty text, everything else literal.
         */
        public fun patternRegex(pattern: String): Regex {
            val sb = StringBuilder("(?:")
            var i = 0
            while (i < pattern.length) {
                when (val c = pattern[i]) {
                    '[' -> sb.append("(?:")
                    ']' -> sb.append(")?")
                    '(' -> sb.append("(?:")
                    ')' -> sb.append(')')
                    '|' -> sb.append('|')
                    '{' -> {
                        val end = pattern.indexOf('}', i)
                        require(end > i) { "unclosed placeholder in $pattern" }
                        sb.append(".+?")
                        i = end
                    }
                    else -> sb.append(Regex.escape(c.toString()))
                }
                i++
            }
            return Regex(sb.append(')').toString())
        }
    }
}
