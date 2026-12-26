package dev.cbomatic.engine.policy

import dev.cbomatic.api.Usage
import dev.cbomatic.engine.config.SafeYaml
import java.time.Instant
import java.time.LocalDate
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** The A.4 match language, operator by operator. */
class MatchLanguageTest {
    private val matcher = Matcher(LocalDate.parse("2027-04-16"), mapOf("min" to JsonPrimitive(600000), "days" to JsonPrimitive(90)))

    private class S(private val fields: Map<String, Any?>, override val usages: Set<Usage> = setOf(Usage.CALLED)) : MatchSubject {
        override fun field(key: String): Any? = fields[key]
    }

    private val alg = S(
        mapOf(
            "base" to "AES", "mode" to "gcm", "keySize" to 128L, "functions" to listOf("decrypt", "encrypt"), "flags" to emptyList<String>(),
            "digest" to "SHA-256", "purpose" to "KEY_DERIVATION", "iterations" to 1000L, "family" to null, "raw" to "AES/GCM/NoPadding",
            "alias" to "Auth", "minExplicitVersion" to "TLSv1", "expiration" to LocalDate.parse("2027-05-01"),
            "notAfter" to Instant.parse("2027-01-01T00:00:00Z"), "privateKeyShipped" to true,
        ),
    )

    private fun m(yaml: String): JsonObject =
        RuleYamlLoader.toJson(SafeYaml.load(yaml.toByteArray(), "t")) as JsonObject

    private fun hit(yaml: String, s: MatchSubject = alg) = matcher.matches(m(yaml), s)

    @Test
    fun `equals is case-insensitive, dash and underscore are the same, except case-sensitive keys`() {
        assertTrue(hit("{ base: aes, mode: GCM }"))
        assertTrue(hit("{ purpose: key-derivation }"))
        assertTrue(hit("{ alias: Auth }"))
        assertFalse(hit("{ alias: auth }"), "alias is case-sensitive")
        assertTrue(hit("{ base: [DES, AES] }"), "a list equals any")
        assertTrue(hit("{ privateKeyShipped: true }"))
    }

    @Test
    fun `all keys must hold, and the combinators all any not`() {
        assertFalse(hit("{ base: AES, mode: cbc }"))
        assertTrue(hit("{ any: [ { mode: cbc }, { mode: gcm } ] }"))
        assertTrue(hit("{ all: [ { base: AES }, { not: { mode: ecb } } ] }"))
        assertFalse(hit("{ not: { base: AES } }"))
    }

    @Test
    fun `numeric compare, parameters and protocol version order`() {
        assertTrue(hit("{ keySize: { gte: 128, lt: 129 } }"))
        assertFalse(hit("{ keySize: { gt: 128 } }"))
        assertTrue(hit("{ iterations: { lt: \$params.min } }"))
        assertTrue(hit("{ minExplicitVersion: { lt: \"1.2\" } }"), "TLSv1 < 1.2")
        assertFalse(hit("{ minExplicitVersion: { lt: \"1.0\" } }"))
    }

    @Test
    fun `list operators contains any only empty`() {
        assertTrue(hit("{ functions: { contains: encrypt } }"))
        assertTrue(hit("{ functions: { any: [wrap, decrypt] } }"))
        assertTrue(hit("{ functions: { only: [decrypt, encrypt, wrap] } }"))
        assertFalse(hit("{ functions: { only: [decrypt] } }"))
        assertFalse(hit("{ flags: { only: [CONST_IV] } }"), "only needs a non-empty list")
        assertTrue(hit("{ flags: { empty: true } }"))
    }

    @Test
    fun `glob, absent and null values`() {
        assertTrue(hit("{ raw: { glob: \"aes/*\" } }"))
        assertTrue(hit("{ raw: { glob: [\"DES*\", \"AES/?CM*\"] } }"))
        assertTrue(hit("{ family: { absent: true } }"))
        assertFalse(hit("{ family: AES }"), "null fails equality")
        assertFalse(hit("{ family: { lt: 3 } }"), "null fails every comparison")
        assertTrue(hit("{ not: { family: { any: [AES] } } }"), "not of a null test holds")
        assertTrue(hit("{ unknownField: { absent: true } }"))
    }

    @Test
    fun `dates - before asOf and withinDays, past dates included`() {
        assertTrue(hit("{ expiration: { withinDays: \$params.days } }"))
        assertFalse(hit("{ expiration: { before: \$asOf } }"))
        assertTrue(hit("{ notAfter: { before: \$asOf } }"))
        assertTrue(hit("{ notAfter: { withinDays: 1 } }"), "a past date is within any window")
        assertFalse(hit("{ expiration: { withinDays: 10 } }"))
    }

    @Test
    fun `usage holds when one occurrence has a listed usage, any always holds`() {
        val cap = S(emptyMap(), setOf(Usage.CAPABILITY))
        assertFalse(hit("{ usage: [CALLED, CONFIG] }", cap))
        assertTrue(hit("{ usage: any }", cap))
        assertTrue(hit("{ usage: [CAPABILITY] }", S(emptyMap(), setOf(Usage.CALLED, Usage.CAPABILITY))))
    }

    @Test
    fun `validation names the bad key, operator or parameter`() {
        val keys = MatchKeys.ASSET
        fun bad(yaml: String) = assertFailsWith<MatchException> { Matcher.validate(m(yaml), keys, setOf("min"), "match") }.where
        assertEquals("match.colour", bad("{ colour: red }"))
        assertEquals("match.keySize.near", bad("{ keySize: { near: 3 } }"))
        assertEquals("match.iterations.lt", bad("{ iterations: { lt: \$params.max } }"))
        assertEquals("match.any[0].bogus", bad("{ any: [ { bogus: 1 } ] }"))
    }
}
