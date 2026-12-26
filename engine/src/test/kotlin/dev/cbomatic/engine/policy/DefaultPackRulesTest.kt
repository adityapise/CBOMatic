package dev.cbomatic.engine.policy

import dev.cbomatic.api.ActionOwner
import dev.cbomatic.api.QuantumStatus
import dev.cbomatic.api.Status
import dev.cbomatic.api.Usage
import dev.cbomatic.engine.config.SafeYaml
import dev.cbomatic.engine.policy.Fx.named
import kotlin.io.path.nameWithoutExtension
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.serialization.json.JsonObject
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.TestFactory

/**
 * The default pack against its per-rule files (A.4 "Per-rule tests", §10 #8): every `hit:` case fires the rule (and
 * meets its `expect:`), every `noHit:` case does not, and every rule has both lists. Plus the §7.1 precedence cases,
 * the CAPABILITY rule for QV-/HYB- rules and the WEAK-TLS-LT12 limits.
 */
class DefaultPackRulesTest {
    private val cases = PackFixtures.cases()

    @TestFactory
    fun `every hit case fires its rule and every noHit case does not`(): List<DynamicTest> = cases.map { c ->
        DynamicTest.dynamicTest(c.name) {
            val o = PackFixtures.run(c)
            if (c.list == "hit") {
                assertTrue(o.fired, "${c.name}: rule did not fire; hits ${o.subject?.ruleHits?.map { it.ruleId }} notes ${o.notes}")
                val problems = PackFixtures.check(c, o)
                assertTrue(problems.isEmpty(), "${c.name}: $problems")
            } else {
                assertFalse(o.fired, "${c.name}: rule fired; hits ${o.subject?.ruleHits?.map { it.ruleId }} notes ${o.notes}")
                assertTrue(c.spec["expect"] == null, "${c.name}: expect: is for hit cases only")
            }
        }
    }

    @Test
    fun `every rule of the pack has a test file with hit and noHit cases, and every file names a rule`() {
        val files = PackFixtures.files().associate { f -> f.nameWithoutExtension to PackFixtures.load(f) }
        val ids = PackFixtures.pack.pack.rules.map { it.id }
        val missing = ids.filter { id -> files[id]?.let { it.getValue("hit").isEmpty() || it.getValue("noHit").isEmpty() } ?: true }
        assertEquals(emptyList(), missing, "rules without both hit: and noHit: cases")
        assertEquals(emptyList(), files.keys.filter { it !in ids }.sorted(), "test files for unknown rules")
    }

    @TestFactory
    fun `CAPABILITY usage never matches a QV- or HYB- rule`(): List<DynamicTest> =
        cases.filter { it.list == "hit" && (it.rule.startsWith("QV-") || it.rule.startsWith("HYB-")) }.map { c ->
            DynamicTest.dynamicTest(c.name) {
                val o = PackFixtures.run(c, usageOverride = Usage.CAPABILITY)
                assertFalse(o.fired, "${c.name}: fired with usage CAPABILITY")
            }
        }

    @Test
    fun `no QV- or HYB- rule widens usage`() {
        val wide = PackFixtures.pack.pack.rules.filter { r ->
            (r.id.startsWith("QV-") || r.id.startsWith("HYB-")) && r.match?.toString()?.contains("\"usage\"") == true
        }
        assertEquals(emptyList(), wide.map { it.id })
    }

    // ---- §7.1 precedence -------------------------------------------------------------------------------------------

    @Test
    fun `SIGN-DSA takes precedence over QV-DSA for the status, quantum status stays QUANTUM_VULNERABLE`() {
        val o = inline(
            "SIGN-DSA",
            """
            asset: { type: ALGORITHM, analyzer: signing, usage: CONFIG,
                     props: { base: DSA, family: DSA, taxonomy: DSA, primitive: signature, keySize: 1024, flags: [APK_SIGNING] } }
            """,
        )
        assertEquals(listOf("QV-DSA", "SIGN-DSA"), o.subject?.ruleHits?.map { it.ruleId }?.sorted())
        assertEquals(Status.WEAK_NOW, o.subject?.status)
        assertEquals(QuantumStatus.QUANTUM_VULNERABLE, o.subject?.quantumStatus)
        // QV-DSA on APK signing is the platform's to solve; SIGN-DSA stays with the vendor (auto-decision P16a #1).
        assertEquals(ActionOwner.PLATFORM, o.subject?.ruleHits?.single { it.ruleId == "QV-DSA" }?.actionOwner)
        assertEquals(ActionOwner.VENDOR_NOW, o.subject?.ruleHits?.single { it.ruleId == "SIGN-DSA" }?.actionOwner)
    }

    @Test
    fun `WEAK_NOW takes precedence over ACTION_REQUIRED on one asset`() {
        val o = inline(
            "NSC-CLEARTEXT",
            """
            asset: { type: PROTOCOL, usage: CONFIG, analyzer: tls, props: { cleartextPermitted: true, overridePins: true } }
            """,
        )
        val ids = o.subject?.ruleHits?.map { it.ruleId }.orEmpty()
        assertTrue("NSC-CLEARTEXT" in ids && "NSC-OVERRIDE-PINS" in ids && "QV-TLS-KEX" in ids, "$ids")
        assertEquals(Status.WEAK_NOW, o.subject?.status)
        assertEquals(QuantumStatus.QUANTUM_VULNERABLE, o.subject?.quantumStatus)
    }

    @Test
    fun `ACTION_REQUIRED takes precedence over QUANTUM_VULNERABLE`() {
        val o = inline("NSC-OVERRIDE-PINS", "asset: { type: PROTOCOL, usage: CONFIG, analyzer: tls, props: { overridePins: true } }")
        assertEquals(Status.ACTION_REQUIRED, o.subject?.status)
        assertEquals(QuantumStatus.QUANTUM_VULNERABLE, o.subject?.quantumStatus)
    }

    @Test
    fun `WEAK_NOW hides QUANTUM_RESISTANT in the status but not in the quantum status`() {
        val o = inline(
            "WEAK-STATIC-IV",
            "asset: { type: ALGORITHM, props: { base: AES, family: AES, taxonomy: SYM, primitive: ae, mode: gcm, keySize: 256, flags: [CONST_IV] } }",
        )
        assertEquals(Status.WEAK_NOW, o.subject?.status)
        assertEquals(QuantumStatus.QUANTUM_RESISTANT, o.subject?.quantumStatus)
    }

    // ---- WEAK-TLS-LT12 limits ----------------------------------------------------------------------------------------

    @Test
    fun `WEAK-TLS-LT12 never fires on a platform default or on the SSL and TLS context names`() {
        val specs = listOf(
            "asset: { type: PROTOCOL, usage: CONFIG, props: { stack: platform } }",
            "asset: { type: PROTOCOL, usage: CONFIG, props: { stack: platform, versions: [TLSv1, TLSv1.1, TLSv1.2], platformRange: \"API 21-35: TLS 1.0-1.3\" } }",
            "asset: { type: PROTOCOL, props: { sslContextName: SSL } }",
            "asset: { type: PROTOCOL, props: { sslContextName: TLS } }",
            "asset: { type: PROTOCOL, props: { sslContextName: SSL, minExplicitVersion: SSL } }",
            "asset: { type: PROTOCOL, props: { sslContextName: TLS, minExplicitVersion: TLS } }",
        )
        for (s in specs) assertFalse(inline("WEAK-TLS-LT12", s).fired, s)
        assertTrue(inline("WEAK-TLS-LT12", "asset: { type: PROTOCOL, props: { sslContextName: TLSv1, minExplicitVersion: TLSv1 } }").fired)
    }

    @Test
    fun `end to end, platform TLS on the default pack gets QV-TLS-KEX owned by the platform and no WEAK-TLS-LT12`() {
        val out = Fx.run(listOf(Fx.tls()), pack = PackFixtures.pack).assets
        val p = out.named("proto:")
        assertEquals(listOf("QV-TLS-KEX"), p.ruleHits.map { it.ruleId })
        assertEquals(ActionOwner.PLATFORM, p.ruleHits.single().actionOwner)
        assertEquals(Status.QUANTUM_VULNERABLE, p.status)
    }

    @Test
    fun `end to end, bare AES on the Cipher sink is ECB with the Android-default note`() {
        val out = Fx.run(listOf(Fx.call("com.example.app.E", "AES")), pack = PackFixtures.pack).assets
        val hit = out.single().ruleHits.single { it.ruleId == "WEAK-AES-ECB" }
        assertTrue(hit.message.endsWith(MessageNotes.DEFAULTED_MODE_NOTE), hit.message)
        assertTrue(hit.sources.any { it.startsWith("RBI/DoS/2026-27/410 para 140") }, "${hit.sources}")
    }

    @Test
    fun `end to end, real normaliser output meets the A_4 matches`() {
        fun hits(alg: String, api: String = "Cipher.getInstance", params: Map<String, String> = emptyMap()) =
            Fx.run(listOf(Fx.call("com.example.app.N", alg, api = api, params = params)), pack = PackFixtures.pack).assets.single().ruleHits.map { it.ruleId }
        assertTrue("WEAK-3DES-ENC" in hits("DESede/CBC/PKCS5Padding", params = mapOf("keySize" to "112")))
        assertTrue("WEAK-BLOWFISH" in hits("Blowfish/CBC/PKCS5Padding"))
        assertTrue("QV-ECDH" in hits("X25519", api = "KeyAgreement.getInstance"))
        assertTrue("QV-EDDSA" in hits("Ed25519", api = "Signature.getInstance"))
        assertTrue("QV-ECIES" in hits("ECIES"))
        val sha512 = hits("PBKDF2WithHmacSHA512", api = "SecretKeyFactory.getInstance", params = mapOf("iterations" to "300000"))
        assertTrue("KDF-OK" in sha512 && "WEAK-PBKDF-ITER" !in sha512, "$sha512")
    }

    private fun inline(rule: String, yaml: String): PackFixtures.Outcome {
        val spec = RuleYamlLoader.toJson(SafeYaml.load(yaml.trimIndent().toByteArray(Charsets.UTF_8), "inline")) as JsonObject
        return PackFixtures.run(PackFixtures.Case(rule, "hit", 0, spec))
    }
}
