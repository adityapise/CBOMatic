package dev.cbomatic.engine.policy

import dev.cbomatic.api.AlgFlag
import dev.cbomatic.api.Hndl
import dev.cbomatic.api.Severity
import dev.cbomatic.api.Usage
import dev.cbomatic.engine.policy.Fx.call
import dev.cbomatic.engine.policy.Fx.hitIds
import dev.cbomatic.engine.policy.Fx.lib
import dev.cbomatic.engine.policy.Fx.named
import java.nio.file.Files
import java.time.LocalDate
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** A.4 evaluation order: matching, suppression, severity, annotations, notes, effective dates, fail-on, top actions. */
class PolicyEngineTest {
    @Test
    fun `suppressedBy removes a hit when the suppressing rule hits the same asset`() {
        val seeded = call("com.example.app.R", "SHA1PRNG", api = "SecureRandom.getInstance", flags = listOf(AlgFlag.CONST_SEED), provider = "Crypto")
        val plain = call("com.example.app.Q", "DRBG", api = "SecureRandom.getInstance", flags = listOf(AlgFlag.CONST_SEED))
        val out = Fx.run(listOf(seeded, plain)).assets
        assertEquals(listOf("WEAK-SEEDED-RNG"), out.named("alg:sha1prng").hitIds())
        // RNG-SEED-SUPPLEMENTAL sets no status, so the algorithm also gets UNKNOWN-ALG (A.4 step 6).
        assertEquals(listOf("RNG-SEED-SUPPLEMENTAL", "UNKNOWN-ALG"), out.named("alg:drbg").hitIds())
    }

    @Test
    fun `severityWhen picks the first matching entry, else the base severity`() {
        val gcm = call("com.example.app.A", "AES/GCM/NoPadding", params = mapOf("keySize" to "256"), flags = listOf(AlgFlag.CONST_IV))
        val cbc = call("com.example.app.B", "AES/CBC/PKCS5Padding", params = mapOf("keySize" to "256"), flags = listOf(AlgFlag.CONST_IV))
        val out = Fx.run(listOf(gcm, cbc)).assets
        assertEquals(Severity.HIGH, out.named("alg:aes-256-gcm").ruleHits.single { it.ruleId == "WEAK-STATIC-IV" }.severity)
        assertEquals(Severity.MEDIUM, out.named("alg:aes-256-cbc").ruleHits.single { it.ruleId == "WEAK-STATIC-IV" }.severity)
    }

    @Test
    fun `parameters are substituted and hits are sorted by severity then rule id`() {
        val a = Fx.run(listOf(call("com.example.app.K", "PBKDF2WithHmacSHA1", api = "SecretKeyFactory.getInstance", params = mapOf("iterations" to "1000")))).assets.single()
        assertEquals(listOf("WEAK-PBKDF-ITER"), a.hitIds())
        val rsa = Fx.run(listOf(call("com.example.app.K", "RSA/ECB/PKCS1Padding", params = mapOf("keySize" to "1024")))).assets.single()
        assertEquals(listOf("WEAK-RSA-LT2048", "QV-RSA"), rsa.hitIds())
    }

    @Test
    fun `an annotation adds its source to the WEAK_NOW hits of algorithms and protocols only`() {
        val des = Fx.run(listOf(call("com.example.app.D", "DES/CBC/PKCS5Padding"))).assets.single()
        assertTrue(des.ruleHits.single().sources.any { it.startsWith("RBI/DoS/2026-27/410") })
        val rsa = Fx.run(listOf(call("com.example.app.K", "RSA/ECB/PKCS1Padding", params = mapOf("keySize" to "1024")))).assets.single()
        assertTrue(rsa.ruleHits.single { it.ruleId == "QV-RSA" }.sources.none { it.startsWith("RBI") }, "QV hits are not annotated")
    }

    @Test
    fun `capabilities never count - the default usage filter is CALLED and CONFIG`() {
        val cap = call("com.example.app.Off", "DES/CBC/PKCS5Padding", usage = Usage.CAPABILITY)
        val r = Fx.pipeline().run(PipelineInput(listOf(cap), emptyList(), Fx.product, Fx.options(), Fx.subject, Fx.asOf, null, includeCapabilities = true))
        val a = r.assets.single()
        assertTrue(a.hitIds().none { it == "WEAK-DES" })
        assertEquals(listOf("UNKNOWN-ALG"), a.hitIds())
    }

    @Test
    fun `a rule with an effective date still fires before it, with the date in front of the message`() {
        val pin = Fx.pin("r/mIkG3eEpVdm+u/ko/cwxzOMo1bk4TyHIlByibiA5E=", Fx.caKey())
        val before = Fx.run(listOf(pin), asOf = LocalDate.parse("2027-01-10")).assets.named("cert:").ruleHits.single { it.ruleId == "PIN-P256-PUBLIC-CA" }
        assertEquals("From 2027-03-15: Pinned public P-256 CA key.", before.message)
        val after = Fx.run(listOf(pin)).assets.named("cert:").ruleHits.single { it.ruleId == "PIN-P256-PUBLIC-CA" }
        assertEquals("Pinned public P-256 CA key.", after.message)
    }

    @Test
    fun `pin expiry - within the window MEDIUM, past the as-of date HIGH`() {
        fun sev(exp: String) = Fx.run(listOf(Fx.pin("r/mIkG3eEpVdm+u/ko/cwxzOMo1bk4TyHIlByibiA5E=", null, LocalDate.parse(exp))))
            .assets.named("pin:").ruleHits.singleOrNull { it.ruleId == "PIN-EXPIRY" }?.severity
        assertEquals(Severity.MEDIUM, sev("2027-06-01"))
        assertEquals(Severity.HIGH, sev("2027-01-01"))
        assertEquals(null, sev("2028-01-01"))
    }

    @Test
    fun `disabled rules never fire`() {
        val out = Fx.run(listOf(call("com.example.app.A", "AES/GCM/NoPadding", params = mapOf("keySize" to "128")))).assets.single()
        assertTrue(out.hitIds().none { it == "DISABLED-ALL" })
        assertEquals(listOf("SYM-OK"), out.hitIds())
    }

    @Test
    fun `component notes match libraries and count for --fail-on`() {
        val ssl = lib("openssl", "lib/arm64-v8a/libssl.so", "1.1.1w", ecosystem = "native", file = "lib/arm64-v8a/libssl.so")
        val r = Fx.run(listOf(ssl))
        val note = r.componentNotes.single()
        assertEquals("LIB-EOL-OPENSSL", note.hit.ruleId)
        assertEquals(r.components.single { it.name == "openssl (libssl.so)" }.ref, note.componentRef)
        assertEquals(listOf(Severity.MEDIUM), r.hitSeverities)
    }

    @Test
    fun `--fail-on severities hold every asset hit and note, never an inherited status`() {
        val der = Fx.certificate(Fx.rsaKeySpki(1024), cn = "Leaf", issuerCn = "Issuer")
        val r = Fx.run(listOf(Fx.cert(der)))
        val hits = r.assets.flatMap { it.ruleHits }.map { it.severity }
        assertEquals(hits.sorted(), r.hitSeverities.sorted())
        assertTrue(r.assets.named("cert:").ruleHits.isEmpty(), "the certificate's WEAK_NOW is inherited: no hit")
    }

    @Test
    fun `top actions sort by severity, then hndlExposure, then asset name`() {
        val r = Fx.run(
            listOf(
                call("com.example.app.E", "ECDH", api = "KeyAgreement.getInstance", params = mapOf("curve" to "secp256r1")),
                call("com.example.app.D", "DES/CBC/PKCS5Padding"),
                call("com.example.app.T", "AES/CBC/PKCS5Padding", params = mapOf("keySize" to "256"), flags = listOf(AlgFlag.CONST_IV)),
            ),
        )
        // All three are MEDIUM (ECDH raised by hndl in APP code); ECDH has hndlExposure=yes, the other two follow by name.
        assertEquals(listOf("QV-ECDH", "WEAK-STATIC-IV", "WEAK-DES"), r.topActions.map { it.hit.ruleId })
        assertTrue(r.topActions.all { it.hit.severity == Severity.MEDIUM })
        val hit = r.topActions.last().hit
        val a = TopAction("alg:a:1", "a", Hndl.NO, hit)
        val b = TopAction("alg:b:1", "b", Hndl.YES, hit)
        assertEquals(listOf(b, a), listOf(a, b).sortedWith(TopActions.order), "same severity: hndlExposure=yes first, before the name")
    }

    @Test
    fun `a custom policy is marked and warns CBM-W009`() {
        val tmp = Files.createTempFile("pack", ".yaml")
        try {
            Files.write(tmp, Fx.resource("/pack16a/test-pack.yaml"))
            val custom = RuleYamlLoader.fromPath(tmp)
            assertTrue(custom.ref.custom)
            val r = Fx.run(emptyList(), pack = custom)
            assertTrue(r.warnings.any { it.startsWith("CBM-W009") })
            assertTrue(r.rulePack.custom)
        } finally {
            Files.deleteIfExists(tmp)
        }
    }
}
