package dev.cbomatic.engine.policy

import dev.cbomatic.api.AlgFlag
import dev.cbomatic.api.AlgorithmProps
import dev.cbomatic.api.Asset
import dev.cbomatic.api.AssetType
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.IdentityKeys
import dev.cbomatic.api.InputFact
import dev.cbomatic.api.Location
import dev.cbomatic.api.PrivateKeyFound
import dev.cbomatic.api.Purpose
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.RsaToday
import dev.cbomatic.api.Status
import dev.cbomatic.api.Usage
import dev.cbomatic.engine.attribute.ownerHint
import dev.cbomatic.engine.merge.MergedAsset
import dev.cbomatic.engine.merge.ProofPlaces
import dev.cbomatic.engine.merge.RsaProof
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** F02b: what only the merged asset shows, and the order when two values apply. */
class RsaTodayOfTest {
    private val pack = RuleYamlLoader.load(Fx.resource("/cbomatic/policy/default.yaml"), "default.yaml", custom = false)

    private fun key(hint: String, bits: Int) = PrivateKeyFound(Location("classes.dex", null, 4), ownerHint(hint), Usage.CONFIG, Confidence.HIGH, "material", "RSA", bits, "c".repeat(64))

    private fun rsa(vararg hints: String, bits: Int = 1024) = Fx.run(hints.map { key(it, bits) } + Fx.lib("okhttp", "okhttp3"), pack = pack)
        .assets.single { it.type == AssetType.ALGORITHM }

    @Test
    fun `a short key stored only in bundled code is named so, and in app code it is weak today`() {
        val bundled = rsa("okhttp3.internal.X")
        assertEquals(RsaToday.WEAK_ONLY_STORED, bundled.rsaToday)
        assertTrue(bundled.ruleHits.single { it.ruleId == "WEAK-RSA-LT2048" }.message.endsWith("Ask the owner of that code."))
        assertEquals(RsaToday.WEAK_TODAY, rsa("com.example.app.Vault").rsaToday)
        assertEquals(RsaToday.WEAK_TODAY, rsa("okhttp3.internal.X", "com.example.app.Vault").rsaToday)
        assertEquals(RsaToday.FINE_TODAY, rsa("com.example.app.Vault", bits = 2048).rsaToday)
    }

    @Test
    fun `every value, and an unknown use comes before the key size`() {
        val asset = rsa("com.example.app.Vault", bits = 2048)
        val base = asset.props as AlgorithmProps
        fun today(sizes: String?, bits: Int? = null, vararg rules: String, useOpen: Boolean = false, stored: Boolean = false): RsaToday? {
            val props = base.copy(keySize = bits, properties = sizes?.let { sortedMapOf(IdentityKeys.KEY_SIZES to it) } ?: sortedMapOf())
            val proofs = if (useOpen) mapOf(RsaProof.USE_OPEN to ProofPlaces(asset.occurrences, 0)) else emptyMap()
            val merged = MergedAsset(
                asset.bomRef, "k", AssetType.ALGORITHM, props, sortedMapOf(), asset.occurrences, 0, "rsa",
                proofs = proofs, rsaOnlyStored = stored,
            )
            return RsaTodayOf.of(merged, pack.pack.rules.filter { it.id in rules })
        }
        assertEquals(RsaToday.WEAK_TODAY, today(null, 1024, "WEAK-RSA-LT2048", useOpen = true))
        assertEquals(RsaToday.WEAK_ONLY_STORED, today(null, 1024, "WEAK-RSA-LT2048", stored = true))
        assertEquals(RsaToday.CHECK, today(null, null, "CHECK-RSA-RAW", useOpen = true))
        assertEquals(RsaToday.CHECK, today("1024,2048", useOpen = true))
        assertEquals(RsaToday.NO_USE, today(null, null, useOpen = true))
        assertEquals(RsaToday.NO_USE, today(null, 2048, useOpen = true))
        assertEquals(RsaToday.NO_KEY_SIZE, today(null))
        assertEquals(RsaToday.NO_KEY_SIZE, today("2048,unknown"))
        assertEquals(RsaToday.FINE_TODAY, today(null, 2048))
        assertEquals(RsaToday.FINE_TODAY, today("2048,4096"))
    }

    @Test
    fun `a proven PKCS1 encryption without a rule is to check, not fine`() {
        val asset = rsa("com.example.app.Vault", bits = 2048)
        for (bits in listOf(2048, null)) {
            val merged = MergedAsset(
                asset.bomRef, "k", AssetType.ALGORITHM, (asset.props as AlgorithmProps).copy(keySize = bits), sortedMapOf(), asset.occurrences, 0, "rsa",
                proofs = mapOf(RsaProof.ENCRYPT to ProofPlaces(asset.occurrences, 0)),
            )
            assertEquals(RsaToday.CHECK, RsaTodayOf.of(merged, emptyList()), "$bits")
        }
    }

    @Test
    fun `an unknown use is noted only where the mode or function is not seen`() {
        fun proofs(functions: List<String>, unknown: Boolean) = RsaProof.of("pkcs1v15", functions, false, false, unknown)
        assertEquals(listOf(RsaProof.USE_OPEN), proofs(emptyList(), false))
        assertEquals(listOf(RsaProof.USE_OPEN), proofs(listOf("decrypt"), true))
        assertEquals(emptyList(), proofs(listOf("decrypt"), false))
        assertEquals(listOf(RsaProof.ENCRYPT), proofs(listOf("encrypt"), true))
    }

    private fun signature(alg: String, flag: AlgFlag, at: Long) =
        Fx.call("com.example.app.S", alg, "x", mapOf("keySize" to "4096"), listOf(flag), at, Usage.CONFIG, purpose = Purpose.SIGNATURE)

    private fun algorithms(vararg findings: RawFinding): List<Asset> = Fx.run(findings.toList(), pack = pack).assets.filter { it.type == AssetType.ALGORITHM }

    @Test
    fun `a file problem does not make RSA weak`() {
        for ((analyzer, code, rule) in listOf(Triple("ingest", "JANUS", "FIND-JANUS-POLYGLOT"), Triple("signing", "V32_STRIPPED", "SIGN-V32-STRIPPED"))) {
            val fact = InputFact(Location("app.apk", null, 0), null, Usage.CONFIG, Confidence.HIGH, analyzer, code, "x")
            val a = algorithms(signature("SHA256withRSA", AlgFlag.APK_SIGNING, 1), fact).single()
            assertTrue(a.ruleHits.any { it.ruleId == rule }, a.ruleHits.toString())
            assertEquals(Status.WEAK_NOW, a.status)
            assertEquals(RsaToday.FINE_TODAY, a.rsaToday, rule)
        }
    }

    /** The "fine today" sentence says so: nothing relies on a certificate's own signature. */
    @Test
    fun `a self-signed SHA-1 root with a 2048-bit key reads fine today`() {
        val root = Fx.certificate(Fx.rsaKeySpki(2048), ca = true, sigOid = "1.2.840.113549.1.1.5")
        val found = algorithms(Fx.cert(root))
        assertTrue(found.any { "SHA1" in it.name.uppercase().replace("-", "") }, found.map { it.name }.toString())
        assertTrue(found.all { it.rsaToday == RsaToday.FINE_TODAY }, found.map { it.name to it.rsaToday }.toString())
    }

    private fun sha1(flag: AlgFlag?, at: Long, usage: Usage = Usage.CONFIG, cls: String = "com.example.app.S") =
        Fx.call(cls, "SHA1withRSA", "x", mapOf("keySize" to "2048"), listOfNotNull(flag), at, usage, purpose = Purpose.SIGNATURE)

    private fun rsaOnly(vararg findings: RawFinding): Asset = algorithms(*findings).single { it.name.startsWith("RSA") }

    @Test
    fun `a self-signature does not hide a SHA-1 signature in use, in any order`() {
        val used = sha1(AlgFlag.APK_SIGNING, 1)
        val self = sha1(AlgFlag.SELF_SIGNATURE, 2)
        for (a in listOf(rsaOnly(used, self), rsaOnly(self, used))) {
            assertEquals(RsaToday.WEAK_TODAY, a.rsaToday)
            assertEquals(Status.WEAK_NOW, a.status)
            assertTrue(a.ruleHits.none { it.ruleId == "SELF-SIG-INFO" }, a.ruleHits.toString())
            val hit = a.ruleHits.single { it.ruleId == "WEAK-SHA1-SIG" }
            assertEquals(listOf(1L), hit.places.map { it.loc.offset }, "only the signature in use is named")
            assertEquals(2, a.occurrences.size)
        }
    }

    @Test
    fun `it holds for MD5 and ECDSA too`() {
        for ((alg, rule) in listOf("MD5withRSA" to "WEAK-MD5-SIG", "SHA1withECDSA" to "WEAK-SHA1-SIG")) {
            fun use(flag: AlgFlag, at: Long) = Fx.call("com.example.app.S", alg, "x", flags = listOf(flag), offset = at, usage = Usage.CONFIG, purpose = Purpose.SIGNATURE)
            val hits = algorithms(use(AlgFlag.APK_SIGNING, 1), use(AlgFlag.SELF_SIGNATURE, 2)).flatMap { it.ruleHits }
            assertEquals(listOf(1L), hits.first { it.ruleId == rule && it.places.isNotEmpty() }.places.map { it.loc.offset }, alg)
            assertTrue(hits.none { it.ruleId == "SELF-SIG-INFO" }, alg)
        }
    }

    /** The key of such a certificate has the same identity as its signature: it is no use of the signature. */
    @Test
    fun `the own key of an Ed25519 certificate is no signature in use`() {
        val key = java.security.KeyPairGenerator.getInstance("Ed25519").generateKeyPair().public.encoded
        val found = algorithms(Fx.cert(Fx.certificate(key, sigOid = "1.3.101.112")))
        assertTrue(found.flatMap { it.ruleHits }.any { it.ruleId == "SELF-SIG-INFO" }, found.map { it.name to it.ruleHits.map { h -> h.ruleId } }.toString())
    }

    @Test
    fun `without a self-signature the finding keeps the places of the asset`() {
        val a = rsaOnly(sha1(AlgFlag.APK_SIGNING, 1), sha1(null, 3))
        assertTrue(a.ruleHits.single { it.ruleId == "WEAK-SHA1-SIG" }.places.isEmpty())
    }

    /** A library that could make SHA-1 signatures is no proof that anything does. */
    @Test
    fun `a self-signature beside a mere capability stays harmless`() {
        val a = rsaOnly(sha1(AlgFlag.SELF_SIGNATURE, 2), sha1(null, 5, Usage.CAPABILITY))
        assertEquals(RsaToday.FINE_TODAY, a.rsaToday)
        assertTrue(a.ruleHits.none { it.ruleId == "WEAK-SHA1-SIG" }, a.ruleHits.toString())
        assertTrue(a.ruleHits.any { it.ruleId == "SELF-SIG-INFO" }, a.ruleHits.toString())
    }

    @Test
    fun `where one of two sizes was read the note says not every size`() {
        val asset = rsa("com.example.app.Vault", bits = 2048)
        val base = asset.props as AlgorithmProps
        fun note(sizes: String): String? {
            val props = base.copy(keySize = null, properties = sortedMapOf(IdentityKeys.KEY_SIZES to sizes))
            val merged = MergedAsset(asset.bomRef, "k", AssetType.ALGORITHM, props, sortedMapOf(), asset.occurrences, 0, "rsa")
            return MessageNotes.note(MessageNotes.QV_RSA, merged, emptyList())
        }
        assertEquals(MessageNotes.SOME_SIZE_NOTE, note("2048,unknown"))
        assertEquals(MessageNotes.NO_SIZE_NOTE, note("unknown"))
    }

    @Test
    fun `places of an unknown use above the cap are counted`() {
        val calls = (1L..4L).map { Fx.call("com.example.app.C", "RSA/ECB/PKCS1Padding", offset = it) }
        val pipeline = InventoryPipeline(Fx.knowledge, Fx.normaliser, pack, Fx.defaults, 2)
        val a = pipeline.run(PipelineInput(calls, emptyList(), Fx.product, Fx.options(), Fx.subject, Fx.asOf, null, null)).assets
            .single { it.type == AssetType.ALGORITHM }
        assertEquals(2, a.rsaUseNotKnownAt.size)
        assertEquals(2, a.rsaUseNotKnownOmitted)
    }
}
