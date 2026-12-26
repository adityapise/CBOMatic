package dev.cbomatic.engine.policy

import dev.cbomatic.api.Usage
import dev.cbomatic.engine.merge.ProtocolVersions
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.util.Locale
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.longOrNull

/**
 * What a match expression is evaluated against: an asset or a component plus the input facts. [field] returns a
 * String, Long, Boolean, LocalDate, Instant, a List<String>, or null for an unknown or absent value. [usages] are the
 * occurrence usages (empty for components).
 */
public interface MatchSubject {
    public fun field(key: String): Any?

    public val usages: Set<Usage>
}

/** Thrown at load time for a bad match expression; [where] names the field (`match.keySize`). */
public class MatchException(public val where: String, message: String) : RuntimeException("$where: $message")

/**
 * The A.4 match language. A match is a map whose keys must all hold. Combinators `all: [m…]`, `any: [m…]`, `not: m`.
 * A field value is: a scalar (equals; strings compared case-insensitively except `base64` and `alias`, `-` and `_` are
 * the same), a list (equals any), or an operator map (`lt` `lte` `gt` `gte` `contains` `any` `only` `empty` `glob`
 * `absent` `before` `withinDays`, all must hold). `$params.x` and `$asOf` are substituted. A null value fails every test
 * except `absent`. `usage` holds when at least one occurrence has a listed usage; `usage: any` always holds.
 */
public class Matcher(private val asOf: LocalDate, private val params: Map<String, JsonPrimitive>) {

    public fun matches(m: JsonObject, s: MatchSubject): Boolean = m.entries.all { (k, v) ->
        when (k) {
            ALL -> (v as JsonArray).all { matches(it as JsonObject, s) }
            ANY -> (v as JsonArray).any { matches(it as JsonObject, s) }
            NOT -> !matches(v as JsonObject, s)
            USAGE -> usage(v, s.usages)
            else -> test(k, v, s.field(k))
        }
    }

    private fun usage(v: JsonElement, usages: Set<Usage>): Boolean {
        val wanted = scalars(v).map { it.toString() }
        if (wanted.any { it.equals(ANY, ignoreCase = true) }) return true
        return usages.any { u -> wanted.any { it.equals(u.name, ignoreCase = true) } }
    }

    private fun test(key: String, v: JsonElement, actual: Any?): Boolean = when (v) {
        is JsonObject -> v.entries.all { (op, arg) -> op(key, op, arg, actual) }
        is JsonArray -> actual != null && v.any { eq(key, actual, resolve(it)) }
        is JsonPrimitive -> if (v is JsonNull) actual == null else actual != null && eq(key, actual, resolve(v))
    }

    private fun op(key: String, op: String, arg: JsonElement, actual: Any?): Boolean {
        if (op == ABSENT) return (actual == null) == ((arg as JsonPrimitive).booleanOrNull ?: true)
        if (actual == null) return false
        return when (op) {
            LT, LTE, GT, GTE -> {
                val c = compare(key, actual, resolve(arg)) ?: return false
                when (op) {
                    LT -> c < 0
                    LTE -> c <= 0
                    GT -> c > 0
                    else -> c >= 0
                }
            }
            CONTAINS -> list(actual).any { eq(key, it, resolve(arg)) }
            ANY -> list(actual).any { a -> scalars(arg).any { eq(key, a, it) } }
            ONLY -> list(actual).let { l -> l.isNotEmpty() && l.all { a -> scalars(arg).any { eq(key, a, it) } } }
            EMPTY -> list(actual).isEmpty() == ((arg as JsonPrimitive).booleanOrNull ?: true)
            GLOB -> scalars(arg).any { g -> list(actual).any { globRegex(g).matches(it.toString()) } }
            BEFORE -> date(resolve(arg))?.let { d -> instant(actual)?.isBefore(d.atStartOfDay(ZoneOffset.UTC).toInstant()) } ?: false
            WITHIN_DAYS -> (resolve(arg) as? Long)?.let { n ->
                instant(actual)?.isBefore(asOf.plusDays(n).atStartOfDay(ZoneOffset.UTC).toInstant())
            } ?: false
            else -> false
        }
    }

    /** A JSON value with `$params.x` / `$asOf` substituted: String, Long, Boolean or LocalDate. */
    private fun resolve(e: JsonElement): Any? {
        val p = e as? JsonPrimitive ?: return null
        if (p is JsonNull) return null
        if (p.isString) {
            val t = p.content
            if (t == AS_OF) return asOf
            if (t.startsWith(PARAMS)) return params[t.removePrefix(PARAMS)]?.let { resolve(it) }
            return t
        }
        return p.longOrNull ?: p.booleanOrNull ?: p.content
    }

    private fun scalars(e: JsonElement): List<Any?> = when (e) {
        is JsonArray -> e.map { resolve(it) }
        else -> listOf(resolve(e))
    }

    private fun list(actual: Any): List<Any> = (actual as? List<*>)?.filterNotNull() ?: listOf(actual)

    private fun eq(key: String, a: Any, b: Any?): Boolean {
        if (b == null) return false
        if (a is List<*>) return a.filterNotNull().any { eq(key, it, b) }
        if (a is Long || b is Long) return number(a) != null && number(a) == number(b)
        if (a is Boolean || b is Boolean) return a.toString().equals(b.toString(), ignoreCase = true)
        if (key in CASE_SENSITIVE) return a.toString() == b.toString()
        return norm(a.toString()) == norm(b.toString())
    }

    private fun compare(key: String, a: Any, b: Any?): Int? {
        if (b == null) return null
        if (key in VERSION_KEYS) {
            val ra = ProtocolVersions.rank(a.toString()) ?: return null
            val rb = ProtocolVersions.rank(b.toString()) ?: return null
            return ra.compareTo(rb)
        }
        val na = number(a) ?: return null
        val nb = number(b) ?: return null
        return na.compareTo(nb)
    }

    private fun number(v: Any?): Long? = when (v) {
        is Long -> v
        is Int -> v.toLong()
        is String -> v.toLongOrNull()
        else -> null
    }

    private fun date(v: Any?): LocalDate? = when (v) {
        is LocalDate -> v
        is String -> runCatching { LocalDate.parse(v) }.getOrNull()
        else -> null
    }

    private fun instant(v: Any): Instant? = when (v) {
        is Instant -> v
        is LocalDate -> v.atStartOfDay(ZoneOffset.UTC).toInstant()
        else -> null
    }

    public companion object {
        public const val ALL: String = "all"
        public const val ANY: String = "any"
        public const val NOT: String = "not"
        public const val USAGE: String = "usage"
        private const val LT = "lt"
        private const val LTE = "lte"
        private const val GT = "gt"
        private const val GTE = "gte"
        private const val CONTAINS = "contains"
        private const val ONLY = "only"
        private const val EMPTY = "empty"
        private const val GLOB = "glob"
        private const val ABSENT = "absent"
        private const val BEFORE = "before"
        private const val WITHIN_DAYS = "withinDays"
        public const val AS_OF: String = "\$asOf"
        public const val PARAMS: String = "\$params."

        /** The operator keys of a field's value map. */
        public val OPERATORS: Set<String> = setOf(LT, LTE, GT, GTE, CONTAINS, ANY, ONLY, EMPTY, GLOB, ABSENT, BEFORE, WITHIN_DAYS)

        private val CASE_SENSITIVE = setOf("base64", "alias")
        private val VERSION_KEYS = setOf("versions", "minExplicitVersion")

        private fun norm(s: String): String = s.trim().lowercase(Locale.ROOT).replace('-', '_')

        /** Case-insensitive glob: `*` any run, `?` one character, everything else literal. */
        public fun globRegex(g: Any?): Regex = Regex(
            g.toString().map { c ->
                when (c) {
                    '*' -> ".*"
                    '?' -> "."
                    else -> Regex.escape(c.toString())
                }
            }.joinToString(""),
            RegexOption.IGNORE_CASE,
        )

        /**
         * Load-time check (CBM-E011): every key is a known match key or combinator, every operator is known, combinator
         * arguments have the right shape and every `$params.x` names a pack parameter. [keys] are the allowed field keys.
         */
        public fun validate(m: JsonElement, keys: Set<String>, params: Set<String>, where: String) {
            val obj = m as? JsonObject ?: throw MatchException(where, "must be a map")
            for ((k, v) in obj) {
                val at = "$where.$k"
                when (k) {
                    ALL, ANY -> (v as? JsonArray ?: throw MatchException(at, "must be a list of maps")).forEachIndexed { i, e -> validate(e, keys, params, "$at[$i]") }
                    NOT -> validate(v, keys, params, at)
                    USAGE -> checkScalars(v, params, at)
                    !in keys -> throw MatchException(at, "unknown match key '$k'")
                    else -> when (v) {
                        is JsonObject -> v.forEach { (op, arg) ->
                            if (op !in OPERATORS) throw MatchException("$at.$op", "unknown operator '$op'")
                            checkScalars(arg, params, "$at.$op")
                        }
                        else -> checkScalars(v, params, at)
                    }
                }
            }
        }

        private fun checkScalars(v: JsonElement, params: Set<String>, at: String) {
            val items = (v as? JsonArray)?.toList() ?: listOf(v)
            for (e in items) {
                val p = e as? JsonPrimitive ?: throw MatchException(at, "must be a value or a list of values")
                if (p.isString && p.content.startsWith(PARAMS) && p.content.removePrefix(PARAMS) !in params) {
                    throw MatchException(at, "unknown parameter '${p.content}'")
                }
                if (p.isString && p.content.startsWith("$") && p.content != AS_OF && !p.content.startsWith(PARAMS)) {
                    throw MatchException(at, "unknown substitution '${p.content}'")
                }
            }
        }
    }
}
