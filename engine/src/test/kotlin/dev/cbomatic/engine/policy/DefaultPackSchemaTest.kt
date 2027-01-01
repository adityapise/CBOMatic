package dev.cbomatic.engine.policy

import dev.cbomatic.api.ActionOwner
import dev.cbomatic.api.Severity
import dev.cbomatic.api.Status
import java.security.MessageDigest
import java.time.LocalDate
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.serialization.json.long

/** The bundled default pack loads strictly and has the A.4 / §7.3 header, params, rule set and per-rule fields. */
class DefaultPackSchemaTest {
    private val loaded = RuleYamlLoader.bundled()
    private val pack = loaded.pack
    private fun rule(id: String) = pack.rules.single { it.id == id }

    @Test
    fun `header, params and freshness reference`() {
        // 2026.12.0 (26 Dec 2026) came with v0.1.0, 2026.12.1 with v0.1.2, 2026.12.2 with NIST's dates of 30 Dec 2026, 2027.01.0 with Android's TLS plan of 29 Dec 2026 (N02). The review date stays that of the first pack.
        assertEquals(PackHeader("default", "2027.01.0", "2027-01-01", "2027-06-26"), pack.pack)
        assertFalse(loaded.ref.custom)
        assertEquals(emptyList(), loaded.warnings)
        assertEquals(LocalDate.parse("2027-06-26"), loaded.ref.reviewBy)
        val params = pack.params.mapValues { it.value.long }
        assertEquals(
            mapOf("pbkdf2MinIterations" to 600_000L, "pbkdf2MinIterationsSha1" to 1_400_000L, "pbkdf2MinIterationsSha512" to 220_000L, "pinExpiryWarnDays" to 90L),
            params.toSortedMap(),
        )
    }

    /** Outputs cut a text after 512 characters. A rule with a start date gets "From 2027-03-15: " in front. */
    @Test
    fun `no text of a rule is cut in a report`() {
        val texts = pack.rules.flatMap { rule ->
            listOfNotNull(rule.message?.let { if (rule.effective == null) it else "From 2027-03-15: $it" }, rule.whatToDo)
        }
        assertEquals(emptyList<String>(), texts.filter { it.length > 512 })
    }

    /** Bank files name the pack version, so two different packs never share one: a change needs a new version and date. */
    @Test
    fun `a changed pack gets a new version`() {
        val text = javaClass.getResource("/cbomatic/policy/default.yaml")!!.readText().replace("\r\n", "\n")
        val sha = MessageDigest.getInstance("SHA-256").digest(text.toByteArray()).joinToString("") { "%02x".format(it) }
        assertEquals("2027.01.0 c6c7cc58d891c709d6df679df56d3ac5f7d93b22d5ce02474ee4b707b71e33e0", "${pack.pack.version} $sha", "new version and date in default.yaml, then the new hash here")
    }

    @Test
    fun `rule ids are exactly the v0_1 default pack`() {
        assertEquals(EXPECTED_IDS.sorted(), pack.rules.map { it.id }.sorted())
        assertEquals(EXPECTED_IDS.size, pack.rules.size)
    }

    @Test
    fun `every rule is enabled, including the two v3_2 rules`() {
        assertEquals(emptyList(), pack.rules.filter { !it.enabled }.map { it.id })
        assertTrue(rule("SIGN-V32-STRIPPED").match.toString().contains("signing.v32.stripped"))
        assertTrue(rule("HYB-APK-V32").match.toString().contains("signing.v32.hybridPair"))
    }

    @Test
    fun `statuses, severities and owners follow A_4`() {
        val rows = mapOf(
            "QV-RSA" to Triple(Status.QUANTUM_VULNERABLE, Severity.LOW, ActionOwner.VENDOR_PLAN),
            "QV-TLS-KEX" to Triple(Status.QUANTUM_VULNERABLE, Severity.LOW, ActionOwner.VENDOR_PLAN),
            "QV-TLS-GROUPS" to Triple(Status.QUANTUM_VULNERABLE, Severity.LOW, ActionOwner.VENDOR_PLAN),
            "PQC-MLKEM" to Triple(Status.PQC, Severity.INFO, ActionOwner.NONE),
            "HYB-APK-V32" to Triple(Status.HYBRID, Severity.INFO, ActionOwner.NONE),
            "SYM-OK" to Triple(Status.QUANTUM_RESISTANT, Severity.INFO, ActionOwner.NONE),
            "WEAK-BLOWFISH" to Triple(Status.WEAK_NOW, Severity.MEDIUM, ActionOwner.VENDOR_NOW),
            "WEAK-3DES-ENC" to Triple(Status.WEAK_NOW, Severity.MEDIUM, ActionOwner.VENDOR_NOW),
            "SYM-112" to Triple(Status.LEGACY, Severity.LOW, ActionOwner.VENDOR_PLAN),
            "WEAK-TLS-LT12" to Triple(Status.WEAK_NOW, Severity.HIGH, ActionOwner.VENDOR_NOW),
            "SIGN-V32-STRIPPED" to Triple(Status.WEAK_NOW, Severity.CRITICAL, ActionOwner.VENDOR_NOW),
            "PIN-P256-PUBLIC-CA" to Triple(Status.ACTION_REQUIRED, Severity.HIGH, ActionOwner.VENDOR_NOW),
            "CERT-DEBUG-SIGNER" to Triple(Status.ACTION_REQUIRED, Severity.HIGH, ActionOwner.VENDOR_NOW),
            "UNKNOWN-ALG" to Triple(Status.UNKNOWN, Severity.INFO, ActionOwner.NONE),
        )
        rows.forEach { (id, t) -> assertEquals(t, Triple(rule(id).status, rule(id).severity, rule(id).actionOwner), id) }
        listOf("SELF-SIG-INFO", "GCM-TAG-SHORT", "RNG-SEED-SUPPLEMENTAL", "SIGN-CERT-EXPIRED", "SUPPLEMENT-CONFLICT").forEach { assertNull(rule(it).status, it) }
    }

    @Test
    fun `QV rules raise with hndl, carry NIST's dates and are vendor-plan`() {
        val qv = pack.rules.filter { it.id.startsWith("QV-") }
        assertEquals(10, qv.size)
        qv.forEach { r ->
            assertTrue(r.hndlRaise, r.id)
            assertEquals(ActionOwner.VENDOR_PLAN, r.actionOwner, r.id)
            // Every asset gets a line: the last entry is for the rest. The dates themselves: DeadlinesTest.
            assertNull(r.deadlines.last().condition, r.id)
            r.deadlines.forEach { assertEquals("US federal systems (NIST page of 30 Dec 2026), reference", it.jurisdiction, r.id) }
            assertTrue(r.sources.first().endsWith("https://csrc.nist.gov/projects/crypto-transitions/timelines"), r.id)
            // F02b: CWE-327 means broken or risky today, which no QV rule says.
            assertEquals(emptyList(), r.cwe, r.id)
        }
        assertEquals(emptyList(), pack.rules.filter { it.hndlRaise && !it.id.startsWith("QV-") }.map { it.id })
    }

    @Test
    fun `every source has a status_of_source, CWE ids are well formed, masvs is empty in v0_1`() {
        pack.rules.forEach { r ->
            if (r.sources.isNotEmpty()) assertNotNull(r.statusOfSource, r.id)
            r.cwe.forEach { assertTrue(Regex("^CWE-\\d+$").matches(it), "${r.id}: $it") }
            assertEquals(emptyList(), r.masvs, r.id)
        }
    }

    @Test
    fun `annotations and dated rules`() {
        val cyb = rule("RBI-CYB-140")
        assertEquals(RuleKind.ANNOTATION, cyb.kind)
        assertEquals(SourceStatus.BINDING, cyb.statusOfSource)
        assertEquals(listOf("RBI/DoS/2026-27/410 para 140 (binding on banks; applies to vendors through their bank contract)"), cyb.sources)
        assertTrue(cyb.annotates.toString().contains("WEAK_NOW"))
        val qsafe = rule("RBI-QSAFE")
        assertEquals(RuleKind.ANNOTATION, qsafe.kind)
        assertTrue(qsafe.annotates.toString().contains("QUANTUM_VULNERABLE"))
        listOf("end 2027", "end 2028", "end 2029").forEach { assertTrue(qsafe.sources.single().contains(it), it) }
        assertEquals(LocalDate.parse("2027-03-15"), rule("PIN-P256-PUBLIC-CA").effectiveDate)
        assertEquals(listOf("PIN-P256-PUBLIC-CA"), pack.rules.filter { it.effective != null }.map { it.id })
        assertEquals(listOf("WEAK-SEEDED-RNG", "RNG-CRYPTO-PROVIDER-REMOVED"), rule("RNG-SEED-SUPPLEMENTAL").suppressedBy)
    }

    @Test
    fun `component notes are the four of section 7_1`() {
        assertEquals(
            listOf("FIND-KEYSTORE-CONST-PW", "JS-CRYPTOJS-PASSPHRASE", "LIB-DEPRECATED", "LIB-EOL-OPENSSL"),
            pack.rules.filter { it.kind == RuleKind.COMPONENT_NOTE }.map { it.id }.sorted(),
        )
    }

    @Test
    fun `whatToDo sentences the owner fixed word for word`() {
        // Owner, 22 Dec 2026; "(3072 for keys that must last past 2030)" went with NIST's dates of 30 Dec 2026 (N01).
        val texts = mapOf(
            "WEAK-TLS-LT12" to
                "Enable only TLS 1.2 and TLS 1.3 on the socket or HTTP client (setEnabledProtocols or OkHttp ConnectionSpec), and remove older versions.",
            "LIB-DEPRECATED" to "Plan a move to the replacement the library's owner recommends, and record the plan with a date.",
            "WEAK-RSA-LT2048" to
                "Use RSA keys of at least 2048 bits, and plan the move to ML-KEM or ML-DSA.",
        )
        texts.forEach { (id, text) -> assertEquals(text, rule(id).whatToDo, id) }
    }

    @Test
    fun `out-of-scope rules are absent`() {
        val ids = pack.rules.map { it.id }
        listOf("FIND-DEVICE-ID-KEY", "FIND-WEBVIEW-PROCEED").forEach { assertFalse(it in ids, it) }
        assertFalse(ids.any { it.startsWith("CNSA") || it.startsWith("DB-") })
    }

    companion object {
        val EXPECTED_IDS = listOf(
            "QV-RSA", "QV-DSA", "QV-FFDH", "QV-ECDSA", "QV-EDDSA", "QV-ECDH", "QV-ECIES", "QV-EC", "QV-TLS-KEX", "QV-TLS-GROUPS", "TLS-GROUPS-UNKNOWN", "PQC-TLS-GROUPS", "HYB-TLS-GROUPS",
            "PQC-MLKEM", "PQC-MLDSA", "PQC-SLHDSA", "HYB-X25519MLKEM768", "HYB-COMPOSITE-MLDSA", "HYB-APK-V32",
            "SYM-OK", "HASH-OK", "MAC-OK", "KDF-OK", "RNG-OK",
            "WEAK-DES", "WEAK-3DES-ENC", "SYM-112", "WEAK-RC4", "WEAK-RC2", "WEAK-BLOWFISH",
            "WEAK-MD5-SIG", "WEAK-SHA1-SIG", "SELF-SIG-INFO", "WEAK-DIGEST-AS-KDF", "LEGACY-SHA1-KDF", "LEGACY-SHA1-OTHER", "LEGACY-MD5-OTHER",
            "WEAK-RSA-LT2048", "WEAK-EC-LT224", "WEAK-RSA-PKCS1V15-ENC", "WEAK-RSA-RAW", "CHECK-RSA-SIZE", "CHECK-RSA-RAW",
            "WEAK-AES-ECB", "WEAK-STATIC-IV", "WEAK-IV-EQUALS-KEY", "WEAK-GCM-TAG", "GCM-TAG-SHORT", "WEAK-PBKDF-ITER", "WEAK-PASSPHRASE-MD5",
            "WEAK-SEEDED-RNG", "RNG-SEED-SUPPLEMENTAL", "RNG-CRYPTO-PROVIDER-REMOVED", "WEAK-TLS-LT12", "RBI-CYB-140", "RBI-QSAFE",
            "FIND-TRUST-ALL", "FIND-HOSTNAME-ALL", "FIND-PRIVKEY-SHIPPED", "FIND-HARDCODED-KEY", "FIND-KEYSTORE-CONST-PW", "FIND-JANUS-POLYGLOT",
            "PIN-P256-PUBLIC-CA", "PIN-EXPIRY", "PIN-NO-BACKUP", "PIN-SHA1", "NSC-OVERRIDE-PINS", "NSC-CLEARTEXT",
            "SIGN-V32-STRIPPED", "SIGN-V1-SHA1-ONLY", "SIGN-DSA", "SIGN-CERT-EXPIRED", "CERT-EXPIRED", "CERT-DEBUG-SIGNER",
            "LIB-EOL-OPENSSL", "LIB-DEPRECATED", "JS-CRYPTOJS-PASSPHRASE", "SUPPLEMENT-CONFLICT", "UNKNOWN-ALG",
        )
    }
}
