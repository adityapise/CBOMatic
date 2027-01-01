package dev.cbomatic.engine.policy

import dev.cbomatic.api.AlgorithmProps
import dev.cbomatic.api.RuleDeadline
import dev.cbomatic.engine.config.SafeYaml
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.serialization.json.JsonObject

/**
 * The dates of the default pack (§7.2 `deadlines`), each written here by hand from NIST's page
 * csrc.nist.gov/projects/crypto-transitions/timelines of 30 Dec 2026, and the choice of an entry per asset.
 */
class DeadlinesTest {
    private fun json(text: String) = RuleYamlLoader.toJson(SafeYaml.load(text.toByteArray(Charsets.UTF_8), "t")) as JsonObject

    private fun show(d: RuleDeadline): String {
        val deprecated = if (d.deprecatedNow) "now" else d.deprecatedAfter?.toString() ?: "-"
        val disallowed = if (d.disallowedNow) "now" else d.disallowedAfter?.toString() ?: "-"
        return "$deprecated $disallowed ${d.appliesTo}"
    }

    /** The lines of [rule] for one asset with these properties, as "deprecated disallowed applies-to". */
    private fun of(rule: String, props: String, type: String = "ALGORITHM"): List<String> {
        val case = PackFixtures.Case(rule, "hit", 0, json("asset: { type: $type, props: { $props } }"))
        val o = PackFixtures.run(case)
        assertTrue(o.fired, "$rule does not hit: $props")
        return o.deadlines.filter { it.ruleId == rule }.onEach { assertEquals(US, it.jurisdiction) }.map(::show)
    }

    private fun check(rule: String, props: String, expected: String) = assertEquals(listOf(expected), of(rule, props), "$rule: $props")

    private fun ec(base: String, family: String?, curve: String?) =
        "base: $base, taxonomy: ECC, primitive: other" + family?.let { ", family: $it" }.orEmpty() + curve?.let { ", curve: $it" }.orEmpty()

    @Test
    fun `elliptic curves - one row of the page per curve group`() {
        val uses = listOf(Triple("QV-ECDSA", "ECDSA", "ECDSA"), Triple("QV-ECDH", "ECDH", "ECDH"), Triple("QV-EC", null, "EC key"))
        for ((rule, family, name) in uses) {
            val base = family ?: "EC"
            check(rule, ec(base, family, "nist/P-192"), "- now $name on P-192")
            check(rule, ec(base, family, "nist/P-224"), "now 2027 $name on P-224 or P-256")
            check(rule, ec(base, family, "nist/P-256"), "now 2027 $name on P-224 or P-256")
            check(rule, ec(base, family, "nist/P-384"), "2028 2032 $name on P-384 or P-521")
            check(rule, ec(base, family, "nist/P-521"), "2028 2032 $name on P-384 or P-521")
        }
    }

    @Test
    fun `elliptic curves without a date`() {
        val uses = listOf(Triple("QV-ECDSA", "ECDSA", "ECDSA"), Triple("QV-ECDH", "ECDH", "ECDH"), Triple("QV-EC", null, "EC key"))
        for ((rule, family, name) in uses) {
            val base = family ?: "EC"
            check(rule, ec(base, family, null), "- - $name, curve not known or not covered here; P-256 and P-384 have different dates")
            // A size without a curve is no curve.
            check(rule, ec(base, family, null) + ", keySize: 256", "- - $name, curve not known or not covered here; P-256 and P-384 have different dates")
            check(rule, ec(base, family, "secg/secp256k1"), "- - $name on secp256k1, not named on NIST's page")
        }
        check("QV-EC", ec("EC", null, "other/Curve25519"), "- - EC key on Curve25519 or Curve448, use not known; NIST's page names only Ed25519 and Ed448")
        check("QV-ECDH", ec("X25519", "ECDH", "other/Curve25519"), "- - X25519 or X448, not named on NIST's page")
        check("QV-ECDH", ec("X448", "ECDH", "other/Curve448"), "- - X25519 or X448, not named on NIST's page")
        check("QV-ECDH", ec("XDH", "ECDH", null), "- - X25519 or X448, not named on NIST's page")
        check("QV-ECDH", ec("HPKE", "HPKE", "nist/P-256"), "- - HPKE, not named on NIST's page")
        check("QV-ECIES", ec("ECIES", "ECIES", "nist/P-256"), "- - ECIES, not named on NIST's page")
    }

    @Test
    fun `Ed25519 and Ed448`() {
        check("QV-EDDSA", ec("ED25519", "EdDSA", "other/Curve25519"), "now 2027 Ed25519")
        check("QV-EDDSA", ec("ED448", "EdDSA", "other/Curve448"), "2028 2032 Ed448")
        check("QV-EDDSA", ec("EDDSA", "EdDSA", null), "- - EdDSA, curve not known; Ed25519 and Ed448 have different dates")
    }

    private fun rsa(more: String, primitive: String = "other") = "base: RSA, taxonomy: RSA, primitive: $primitive" + if (more.isEmpty()) "" else ", $more"

    private fun sizes(list: String) = "properties: { \"cbomatic:keySizes\": \"$list\" }"

    @Test
    fun `RSA by key size`() {
        val large = "2028 2032 RSA of 2048 bits or more, for signatures or OAEP"
        val unknown = "- - RSA, key size not known"
        check("QV-RSA", rsa("keySize: 2047"), "- now RSA under 2048 bits")
        check("QV-RSA", rsa("keySize: 2048"), large)
        check("QV-RSA", rsa("keySize: 4096"), large)
        check("QV-RSA", rsa(""), unknown)
        check("QV-RSA", rsa(sizes("2048,4096")), large)
        check("QV-RSA", rsa(sizes("512,1024")), "- now RSA under 2048 bits")
        check("QV-RSA", rsa(sizes("1024,2048")), "- - RSA, key sizes below and above 2048 bits are possible; they have different dates")
        check("QV-RSA", rsa(sizes("3072,unknown")), unknown)
        check("QV-RSA", rsa(sizes("1024,unknown")), unknown)
    }

    @Test
    fun `RSA by use and padding`() {
        val large = "2028 2032 RSA of 2048 bits or more, for signatures or OAEP"
        val v15 = "- now RSA encryption with PKCS#1 v1.5 padding"
        val open = "- - RSA encryption, padding not known or none"
        check("QV-RSA", rsa("keySize: 3072, padding: oaep", "pke"), large)
        check("QV-RSA", rsa("padding: oaep", "pke"), "- - RSA, key size not known")
        check("QV-RSA", rsa("keySize: 3072, padding: pkcs1v15", "signature"), large)
        check("QV-RSA", rsa("keySize: 3072, padding: other", "signature"), large)
        check("QV-RSA", rsa("keySize: 3072, padding: pkcs1v15", "pke"), v15)
        check("QV-RSA", rsa("padding: pkcs1v15", "pke"), v15)
        check("QV-RSA", rsa("keySize: 3072, padding: raw", "pke"), open)
        check("QV-RSA", rsa("keySize: 3072", "pke"), open)
        check("QV-RSA", rsa("keySize: 1024, padding: raw", "pke"), "- now RSA under 2048 bits")
    }

    @Test
    fun `DSA, Diffie-Hellman and TLS`() {
        check("QV-DSA", "base: DSA, taxonomy: DSA, family: DSA, primitive: signature, keySize: 3072", "- now DSA, every key size")
        val dh = "base: DH, taxonomy: FFDH, family: FFDH, primitive: key-agree"
        check("QV-FFDH", "$dh, keySize: 1024", "- now Diffie-Hellman under 2048 bits")
        // From 2048 bits the page has a date for safe-prime groups and another for FIPS 186-type ones; the scan sees neither.
        check("QV-FFDH", "$dh, keySize: 2048", "- - Diffie-Hellman, group not known; the dates depend on it")
        check("QV-FFDH", dh, "- - Diffie-Hellman, group not known; the dates depend on it")
        assertEquals(listOf("- - TLS key exchange, depends on the group agreed with the server"), of("QV-TLS-KEX", "type: tls", "PROTOCOL"))
    }

    @Test
    fun `Triple DES has no deadline line`() {
        val props = "base: DESEDE, family: 3DES, taxonomy: SYM, primitive: block-cipher, keySize: 168"
        assertEquals(emptyList(), of("SYM-112", "$props, functions: [decrypt]"))
        assertEquals(emptyList(), of("WEAK-3DES-ENC", "$props, functions: [encrypt]"))
        val r = PackFixtures.rule("SYM-112")
        assertFalse(listOfNotNull(r.message, r.whatToDo).any { "2030" in it })
    }

    @Test
    fun `SHA-1 outside signatures`() {
        val mac = "base: HMAC, taxonomy: MAC, primitive: mac, digest: SHA-1"
        check("LEGACY-SHA1-KDF", mac, "now 2030 HMAC with SHA-1, key size not known; dates are for 112 bits or more, shorter is disallowed now")
        check("LEGACY-SHA1-KDF", "$mac, keySize: 111", "- now HMAC with SHA-1 and a key under 112 bits")
        check("LEGACY-SHA1-KDF", "$mac, keySize: 112", "now 2030 HMAC with SHA-1 and a key of 112 bits or more")
        val kdf = "taxonomy: KDF, primitive: kdf, digest: SHA-1"
        check("LEGACY-SHA1-KDF", "base: PBKDF2, $kdf", "now 2030 PBKDF2 with SHA-1")
        check("LEGACY-SHA1-KDF", "base: HKDF, $kdf", "- - HKDF with SHA-1, on NIST's page only as part of a key agreement")
        check("LEGACY-SHA1-KDF", "base: PBE, $kdf", "- - Other key derivation with SHA-1, scheme not known")
        val hash = "base: SHA1, taxonomy: HASH, primitive: hash"
        check("LEGACY-SHA1-OTHER", hash, "now 2030 SHA-1 where it protects data, outside signatures")
        check("LEGACY-SHA1-OTHER", "$hash, purpose: integrity", "now 2030 SHA-1 where it protects data, outside signatures")
        assertEquals(emptyList(), of("LEGACY-SHA1-OTHER", "$hash, purpose: cache-key"), "a cache key is not protection")
    }

    @Test
    fun `two curves in one scan give two lines, the same curve twice gives one`() {
        fun key(cls: String, curve: String) = Fx.call("com.example.app.$cls", "EC", api = "KeyPairGenerator.getInstance", params = mapOf("curve" to curve))
        val out = Fx.run(listOf(key("A", "secp384r1"), key("B", "secp256r1"), key("C", "P-256")), pack = RuleYamlLoader.bundled())
        // In the order of the pack, not of the findings.
        assertEquals(listOf("now 2027 EC key on P-224 or P-256", "2028 2032 EC key on P-384 or P-521"), out.deadlines.map(::show))
        // Each line names the asset whose hit gives it, so that a report can leave out the assets it does not count.
        assertEquals(out.deadlines.map { "EC ${if (it.disallowedAfter == 2027) "nist/P-256" else "nist/P-384"}" }, out.deadlines.map { line ->
            val props = out.assets.single { it.bomRef == line.ref }.props as AlgorithmProps
            "${props.base} ${props.curve}"
        })
    }

    @Test
    fun `an old custom pack keeps its one deadline per rule`() {
        val pack = RuleYamlLoader.load(
            (
                HEAD + "  - { id: MY-RSA, match: { taxonomy: RSA }, severity: LOW, actionOwner: vendor-plan, " +
                    "deadline: { deprecated_after: 2029, disallowed_after: 2031, jurisdiction: \"My bank\" } }\n" +
                    "  - { id: MY-EC, match: { taxonomy: ECC }, severity: LOW, actionOwner: vendor-plan, deadline: { disallowed_after: 2031 } }\n"
                ).toByteArray(),
            "t", custom = true,
        )
        val rsa = Fx.call("com.example.app.A", "RSA", api = "KeyPairGenerator.getInstance", params = mapOf("keySize" to "2048"))
        val out = Fx.run(listOf(rsa), pack = pack)
        assertEquals(listOf(RuleDeadline("MY-RSA", 2029, 2031, "My bank", ref = out.assets.single().bomRef)), out.deadlines)
    }

    @Test
    fun `the first matching entry wins, and an asset without a matching entry has no line`() {
        val pack = RuleYamlLoader.load(
            (
                HEAD + "  - id: MY-RSA\n    match: { taxonomy: RSA }\n    severity: LOW\n    actionOwner: vendor-plan\n    deadlines:\n" +
                    "      - { if: { keySize: { gte: 3072 } }, appliesTo: large, disallowed_after: 2032 }\n" +
                    "      - { if: { keySize: { gte: 2048 } }, appliesTo: medium, disallowed_after: 2028 }\n"
                ).toByteArray(),
            "t", custom = true,
        )
        fun lines(size: String): List<String> {
            val rsa = Fx.call("com.example.app.A", "RSA", api = "KeyPairGenerator.getInstance", params = mapOf("keySize" to size))
            return Fx.run(listOf(rsa), pack = pack).deadlines.map(::show)
        }
        assertEquals(listOf("- 2032 large"), lines("4096"))
        assertEquals(listOf("- 2028 medium"), lines("2048"))
        assertEquals(emptyList(), lines("1024"))
    }

    @Test
    fun `a text with NIST's dates says for whom they are, because findings_csv shows the what-to-do alone`() {
        for (id in listOf("LEGACY-SHA1-KDF", "LEGACY-SHA1-OTHER")) {
            val r = PackFixtures.rule(id)
            for (text in listOf(r.message.orEmpty(), r.whatToDo.orEmpty())) assertTrue(text.endsWith(" (US federal reference)."), "$id: $text")
        }
    }

    @Test
    fun `a DSA signing key is rotated to a key that needs no second rotation`() {
        assertEquals(
            "Rotate the signing key to RSA-4096 or ECDSA P-384 with APK key rotation; older Android versions still need the old key's signature.",
            PackFixtures.rule("SIGN-DSA").whatToDo,
        )
    }

    @Test
    fun `no bundled text has the old dates`() {
        val raw = RuleYamlLoader::class.java.getResourceAsStream(RuleYamlLoader.DEFAULT_RESOURCE)!!.use { String(it.readBytes(), Charsets.UTF_8) }
        assertFalse("2035" in raw)
        assertFalse("initial public draft (Oct 2024) Table 8" in raw)
        assertFalse(PackFixtures.pack.pack.rules.any { it.deadline != null })
    }

    private companion object {
        const val US = "US federal systems (NIST page of 30 Dec 2026), reference"
        const val HEAD = "schemaVersion: 1\npack: { id: t, version: \"1\", date: 2027-01-01, reviewBy: 2027-07-01 }\nrules:\n"
    }
}
