package dev.cbomatic.api

import dev.cbomatic.api.ModelOrder.sortedDistinct
import java.time.Instant
import java.time.LocalDate
import java.util.TreeMap
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class ModelOrderingTest {
    private val key = "alg|aes-128-gcm|ae|128|-|gcm|-|-"

    @Test
    fun `occurrences sort by file, symbol, offset with missing values first`() {
        val a = TestData.occurrence("b.dex", "S", 5)
        val b = TestData.occurrence("a.dex", "T", 9)
        val c = TestData.occurrence("a.dex", "T", null)
        val d = TestData.occurrence("a.dex", null, 1)
        assertEquals(listOf(d, c, b, a), listOf(a, b, c, d, a).sortedDistinct(ModelOrder.occurrence))
    }

    @Test
    fun `an asset rejects unsorted or duplicate occurrences`() {
        val a = TestData.occurrence("a.dex", "S", 1)
        val b = TestData.occurrence("b.dex", "S", 1)
        TestData.asset("alg:x:1", key, TestData.algorithmProps(), listOf(a, b))
        assertFailsWith<IllegalArgumentException> { TestData.asset("alg:x:1", key, TestData.algorithmProps(), listOf(b, a)) }
        assertFailsWith<IllegalArgumentException> { TestData.asset("alg:x:1", key, TestData.algorithmProps(), listOf(a, a)) }
    }

    @Test
    fun `string and enum lists in props must be sorted and distinct`() {
        assertFailsWith<IllegalArgumentException> {
            TestData.algorithmProps().copy(functions = listOf("encrypt", "decrypt"))
        }
        assertFailsWith<IllegalArgumentException> {
            TestData.algorithmProps().copy(flags = listOf(AlgFlag.IV_EQUALS_KEY, AlgFlag.CONST_IV))
        }
    }

    @Test
    fun `a value set holds 2 to 16 sorted constants`() {
        ArgValue.Possible(listOf(ArgValue.Const("AES"), ArgValue.Const("DES")))
        assertFailsWith<IllegalArgumentException> { ArgValue.Possible(listOf(ArgValue.Const("AES"))) }
        assertFailsWith<IllegalArgumentException> { ArgValue.Possible(listOf(ArgValue.Const("DES"), ArgValue.Const("AES"))) }
        assertFailsWith<IllegalArgumentException> { ArgValue.Possible((1..17).map { ArgValue.Const("v%02d".format(it)) }) }
    }

    @Test
    fun `asset JSON uses the kind discriminator, sorted maps and round-trips`() {
        val asset = TestData.asset("alg:aes-128-gcm:915ff7ffd8bfc486", key, TestData.algorithmProps(), listOf(TestData.occurrence("classes.dex", "S", 1)))
            .copy(
                provenance = TreeMap(mapOf(FieldPath("z.last") to Provenance.OBSERVED, FieldPath("a.first") to Provenance.DECLARED)),
                relations = TreeMap(mapOf(RelationKind.ALGORITHM to listOf("alg:a:1"), RelationKind.SIGNATURE_ALG to listOf("alg:b:2"))),
            )
        val json = Json.encodeToString(Asset.serializer(), asset)
        assertTrue(json.contains("\"props\":{\"kind\":\"algorithm\""), json)
        assertTrue(json.indexOf("a.first") < json.indexOf("z.last"))
        assertTrue(json.contains("\"relations\":{\"SIGNATURE_ALG\":[\"alg:b:2\"],\"ALGORITHM\":[\"alg:a:1\"]}"), json)
        assertEquals(asset, Json.decodeFromString(Asset.serializer(), json))
    }

    @Test
    fun `dates and instants use ISO-8601, instants in UTC with Z`() {
        val cert = CertificateProps(
            "00", null, null, null, Instant.parse("2027-04-16T09:30:00Z"), null, listOf(CertRole.APK_SIGNER), CaRole.LEAF,
            null, emptyList(), null, null, debugSigner = false, fromPinDbOnly = false,
        )
        val json = Json.encodeToString(CryptoProps.serializer(), cert)
        assertTrue(json.contains("\"notBefore\":\"2027-04-16T09:30:00Z\""), json)
        assertTrue(json.contains("\"roles\":[\"apk-signer\"]"), json)
        val pack = PackRef("default", "2027.04.0", LocalDate.of(2027, 4, 16), LocalDate.of(2027, 10, 16), custom = false)
        assertTrue(Json.encodeToString(PackRef.serializer(), pack).contains("\"date\":\"2027-04-16\""))
    }

    @Test
    fun `kebab-case enums serialise with their output spelling`() {
        assertEquals("\"vendor-now\"", Json.encodeToString(ActionOwner.serializer(), ActionOwner.VENDOR_NOW))
        assertEquals("\"not-in-artefact\"", Json.encodeToString(UnobservableReason.serializer(), UnobservableReason.NOT_IN_ARTEFACT))
        assertEquals("\"hardcoded-secret\"", Json.encodeToString(KeyKind.serializer(), KeyKind.HARDCODED_SECRET))
        assertEquals("\"cache-key\"", Json.encodeToString(Purpose.serializer(), Purpose.CACHE_KEY))
        assertEquals("\"WEAK_NOW\"", Json.encodeToString(Status.serializer(), Status.WEAK_NOW))
    }

    @Test
    fun `open identifiers keep built-in constants and accept new values`() {
        assertEquals("apk", InputKind.APK.id)
        assertEquals("\"ipa\"", Json.encodeToString(InputKind.serializer(), InputKind("ipa")))
        assertEquals("ios", Platform("ios").id)
    }
}
