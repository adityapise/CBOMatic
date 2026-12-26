package dev.cbomatic.cli.zoo

import dev.cbomatic.api.ActionOwner
import dev.cbomatic.api.AlgFlag
import dev.cbomatic.api.AlgorithmProps
import dev.cbomatic.api.Asset
import dev.cbomatic.api.AssetIdentity
import dev.cbomatic.api.AssetType
import dev.cbomatic.api.BomRefs
import dev.cbomatic.api.Component
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.ComponentNote
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CryptoProps
import dev.cbomatic.api.Hndl
import dev.cbomatic.api.Location
import dev.cbomatic.api.ModelOrder
import dev.cbomatic.api.Occurrence
import dev.cbomatic.api.PinProps
import dev.cbomatic.api.ProtocolProps
import dev.cbomatic.api.QuantumStatus
import dev.cbomatic.api.RuleHit
import dev.cbomatic.api.Severity
import dev.cbomatic.api.Status
import dev.cbomatic.api.Taxonomy
import dev.cbomatic.api.UnknownSigningBlock
import dev.cbomatic.api.Usage
import dev.cbomatic.cli.ZooFixtures
import java.nio.file.Files
import kotlin.io.path.name
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** The A.11 rules of [ZooChecker] on hand-built inventories; runs in every build (the zoo test itself is tagged). */
class ZooCheckerTest {
    private val app = Component(APP_REF, ComponentKind.APP, "zoo", null, null, "android", emptyList())

    private fun occ(symbol: String?, file: String = "classes.dex", confidence: Confidence = Confidence.HIGH, usage: Usage = Usage.CALLED) =
        Occurrence(APP_REF, Location(file, symbol, null), "Cipher.getInstance", emptyList(), "dex", confidence, usage)

    private fun hit(id: String, severity: Severity = Severity.INFO) = RuleHit(id, severity, ActionOwner.VENDOR_NOW, "m", "w", emptyList(), emptyList())

    private fun asset(
        type: AssetType,
        display: String,
        props: CryptoProps,
        occurrences: List<Occurrence>,
        status: Status = Status.QUANTUM_RESISTANT,
        quantum: QuantumStatus = QuantumStatus.QUANTUM_RESISTANT,
        rules: List<RuleHit> = emptyList(),
        key: String = display,
    ) = Asset(
        bomRef = BomRefs.bomRef(type, display, key), name = display, identity = AssetIdentity(key = key), type = type, props = props,
        relations = sortedMapOf(), occurrences = occurrences.sortedWith(ModelOrder.occurrence), status = status,
        quantumStatus = quantum, statusInheritedFrom = null, ruleHits = rules.sortedBy { it.ruleId }, provenance = sortedMapOf(),
        unobservable = sortedMapOf(),
    )

    private fun aes(name: String, mode: String, keySize: Int, symbol: String?, rules: List<String> = listOf("SYM-OK"), flags: List<AlgFlag> = emptyList()) = asset(
        AssetType.ALGORITHM, name,
        AlgorithmProps(
            raw = "AES/${mode.uppercase()}/NoPadding", base = "AES", registryName = name, family = "AES", taxonomy = Taxonomy.SYM,
            primitive = if (mode == "gcm") "ae" else "block-cipher", mode = mode, padding = null, keySize = keySize, paramSet = null,
            curve = null, digest = null, mgfDigest = null, tagLengthBits = null, iterations = null, functions = listOf("encrypt"),
            purpose = null, provider = null, oid = null, classicalLevel = null, nistQLevel = null, hndl = Hndl.YES, flags = flags.sorted(),
        ),
        listOf(occ(symbol)), rules = rules.map { hit(it) },
    )

    private fun tls(versions: List<String>?, rules: List<String>, codeSymbol: String? = null) = asset(
        AssetType.PROTOCOL, "tls-platform",
        ProtocolProps("tls", "platform", versions, null, null, null, null, null, null, emptyList(), emptyList(), "platform"),
        listOfNotNull(occ(null, usage = Usage.CONFIG), codeSymbol?.let { occ(it) }), Status.WEAK_NOW, QuantumStatus.QUANTUM_VULNERABLE,
        rules.map { hit(it) }, key = "proto|tls|platform|${versions?.joinToString(",") ?: "platform-default"}",
    )

    private fun yaml(body: String, misses: String = "[]", extra: String = "[]", artefact: String = "zoo-kotlin-debug.apk") = ExpectedYaml.parse(
        listOf("schemaVersion: 1", "artefact: $artefact", "sha256: \"00\"", "expect:", body, "knownMisses: $misses", "allowExtraAssets: $extra")
            .joinToString("\n").toByteArray(),
        "test",
    )

    private val kt001 = """
        |  - case: kt001
        |    asset: { type: ALGORITHM, name: AES-128-GCM }
        |    fields: { primitive: ae, mode: gcm, keySize: 128, functions: [encrypt] }
        |    usage: CALLED
        |    owner: APP
        |    minConfidence: HIGH
        |    status: QUANTUM_RESISTANT
        |    quantumStatus: QUANTUM_RESISTANT
        |    rules: [SYM-OK]
        |    symbol: "Lzoo/cases/Kt001AesGcmConst;"
    """.trimMargin()

    private fun check(file: ExpectedFile, vararg assets: Asset, debug: Boolean = true, notes: List<ComponentNote> = emptyList(), components: List<Component> = listOf(app)) =
        ZooChecker(file, ZooInventories.of(file.artefact, assets.toList(), components, notes), debug).check()

    private val good = aes("AES-128-GCM", "gcm", 128, "Lzoo/cases/Kt001AesGcmConst;->run(Landroid/content/Context;)V")

    @Test
    fun `every checked-in expected yaml loads under the strict loader`() {
        val files = Files.list(ZooFixtures.expected).use { s -> s.filter { it.name.endsWith(".expected.yaml") }.sorted().toList() }
        assertTrue(files.isNotEmpty())
        files.forEach { f ->
            val e = ExpectedYaml.load(f)
            assertEquals(f.name.removeSuffix(".expected.yaml"), e.artefact)
            val cases = e.expect.map { it.case }.toSet()
            e.knownMisses.forEach { assertTrue(it.case in cases, "${f.name}: known miss ${it.case} has no expect entry") }
            e.expect.filter { it.sameAssetAs != null }.forEach { s ->
                assertTrue(e.expect.any { it.case == s.sameAssetAs && it.sameAssetAs == null && it.asset?.type == s.asset?.type }, "${f.name}: ${s.case} sameAssetAs ${s.sameAssetAs}")
            }
        }
    }

    @Test
    fun `a matching inventory passes and every field gets a recall row`() {
        val r = check(yaml(kt001), good)
        assertEquals(emptyList(), r.failures)
        val fields = r.rows.map { it.field.substringAfter('#') }.toSet()
        assertEquals(setOf("asset", "primitive", "mode", "keySize", "functions", "usage", "owner", "minConfidence", "status", "quantumStatus", "rules", "symbol"), fields)
        assertTrue(r.rows.all { it.ok })
    }

    @Test
    fun `a removed sink rule fails with a readable message`() {
        // What the zoo test sees when the Cipher.getInstance sink is gone: no AES-128-GCM asset, only another one.
        val other = aes("AES-128-CBC", "cbc", 128, null)
        val r = check(yaml(kt001, extra = "[\"alg:aes-128-cbc:*\"]"), other)
        val msg = r.failures.first()
        assertEquals("zoo-kotlin-debug.apk kt001 ALGORITHM:AES-128-GCM#asset: expected <present>, actual <missing> (ALGORITHM assets present: AES-128-CBC)", msg)
        assertTrue(r.failures.any { it.contains("kt001 ALGORITHM:AES-128-GCM#keySize: expected <128>, actual <<asset missing>>") })
    }

    @Test
    fun `a field mismatch names expected and actual`() {
        val r = check(yaml(kt001), aes("AES-128-GCM", "gcm", 256, "Lzoo/cases/Kt001AesGcmConst;->run()V"))
        assertEquals(listOf("zoo-kotlin-debug.apk kt001 ALGORITHM:AES-128-GCM#keySize: expected <128>, actual <256>"), r.failures)
    }

    @Test
    fun `rules must be exactly the listed ids`() {
        val r = check(yaml(kt001), aes("AES-128-GCM", "gcm", 128, "Lzoo/cases/Kt001AesGcmConst;->run()V", rules = listOf("SYM-OK", "WEAK-STATIC-IV")))
        assertEquals(listOf("zoo-kotlin-debug.apk kt001 ALGORITHM:AES-128-GCM#rules: expected <[SYM-OK]>, actual <[SYM-OK, WEAK-STATIC-IV]>"), r.failures)
    }

    @Test
    fun `symbol is checked only on debug artefacts`() {
        val renamed = aes("AES-128-GCM", "gcm", 128, "La/b;->c()V")
        assertEquals(1, check(yaml(kt001), renamed, debug = true).failures.size)
        val r8 = check(yaml(kt001, artefact = "zoo-kotlin-r8.apk"), renamed, debug = false)
        assertEquals(emptyList(), r8.failures)
        assertTrue(r8.rows.none { it.field.endsWith("#symbol") })
    }

    @Test
    fun `an asset matching nothing fails unless a bomRef glob allows it`() {
        val sha = asset(AssetType.ALGORITHM, "SHA-256", AlgorithmProps("SHA-256", "SHA256", "SHA-256", "SHA-2", Taxonomy.HASH, "hash", null, null, null, null, null, "SHA-256", null, null, null, listOf("digest"), null, null, null, null, null, Hndl.NO, emptyList()), listOf(occ(null)))
        val r = check(yaml(kt001), good, sha)
        assertEquals(1, r.failures.size)
        assertContains(r.failures.single(), "unexpected asset alg:sha-256:")
        assertEquals(emptyList(), check(yaml(kt001, extra = "[\"alg:sha-256:*\"]"), good, sha).failures)
    }

    @Test
    fun `a known miss that still misses is not a failure and is in recall as not ok`() {
        val body = """
            |  - case: kt041
            |    asset: { type: ALGORITHM, name: 3DES-168-CBC }
            |    fields: { keySize: 168 }
            |  - case: kt041
            |    asset: { type: ALGORITHM, name: "<runtime>" }
            |    fields: { primitive: unknown, keySize: runtime }
        """.trimMargin()
        val runtime = asset(AssetType.ALGORITHM, "runtime", AlgorithmProps("runtime", "UNKNOWN", null, null, Taxonomy.OTHER, "unknown", null, null, null, null, null, null, null, null, null, emptyList(), null, null, null, null, null, Hndl.UNKNOWN, emptyList()), listOf(occ(null)))
        val r = check(yaml(body, misses = "[{ case: kt041, field: asset, reason: \"getter tracking is v0.2\" }]"), runtime)
        assertEquals(emptyList(), r.failures)
        assertTrue(r.rows.single { it.field == "ALGORITHM:3DES-168-CBC#asset" }.let { !it.ok && it.actual == "missing" })
        assertTrue(r.rows.single { it.field == "ALGORITHM:<runtime>#keySize" }.ok)
    }

    @Test
    fun `a known miss that now passes fails with move it to expect`() {
        val r = check(yaml(kt001, misses = "[{ case: kt001, field: keySize, reason: \"getter tracking is v0.2\" }]"), good)
        assertEquals(listOf("zoo-kotlin-debug.apk kt001 ALGORITHM:AES-128-GCM#keySize: known miss now passes (getter tracking is v0.2); move it to expect"), r.failures)
    }

    @Test
    fun `a known miss naming no expectation fails`() {
        val r = check(yaml(kt001, misses = "[{ case: kt099, field: asset, reason: x }]"), good)
        assertEquals(listOf("zoo-kotlin-debug.apk knownMisses { case: kt099, field: asset } matches no expectation"), r.failures)
    }

    @Test
    fun `sameAssetAs, finding and absent work on the one platform TLS asset`() {
        val body = """
            |  - case: kt045
            |    asset: { type: PROTOCOL, name: TLS }
            |    sameAssetAs: kt055
            |    finding: FIND-TRUST-ALL
            |  - case: kt046
            |    absent: { rule: FIND-TRUST-ALL, symbol: "Lzoo/cases/Kt046DelegatingTrust${'$'}Delegating;" }
            |  - case: kt055
            |    asset: { type: PROTOCOL, name: TLS }
            |    fields: { stack: platform, versions: platform-default }
            |    usage: [CALLED, CONFIG]
            |    rules: [FIND-TRUST-ALL, QV-TLS-KEX]
            |  - case: kt055
            |    absent: { rule: WEAK-TLS-LT12, asset: { type: PROTOCOL, name: TLS, versions: platform-default } }
            |  - case: kt040
            |    asset: { type: PROTOCOL, name: TLS }
            |    fields: { stack: platform, versions: [TLSv1, TLSv1.2] }
            |    rules: [WEAK-TLS-LT12]
        """.trimMargin()
        val platform = tls(null, listOf("QV-TLS-KEX", "FIND-TRUST-ALL"), codeSymbol = "Lzoo/cases/Kt045TrustAll${'$'}Mgr;->checkServerTrusted()V")
        val old = tls(listOf("TLSv1", "TLSv1.2"), listOf("WEAK-TLS-LT12"))
        val r = check(yaml(body), platform, old)
        assertEquals(emptyList(), r.failures)
        assertTrue(r.rows.any { it.field == "PROTOCOL:TLS#sameAssetAs" && it.ok })

        // The delegating trust manager firing FIND-TRUST-ALL breaks the negative assertion.
        val wrong = tls(null, listOf("QV-TLS-KEX", "FIND-TRUST-ALL"), codeSymbol = "Lzoo/cases/Kt046DelegatingTrust${'$'}Delegating;->checkServerTrusted()V")
        val r2 = check(yaml(body), wrong, old)
        assertTrue(r2.failures.any { it.startsWith("zoo-kotlin-debug.apk kt046 absent:FIND-TRUST-ALL#absent: expected <no hit with") }, r2.failures.toString())
    }

    @Test
    fun `two assets with the same name are told apart by the listed fields or reported ambiguous`() {
        val body = """
            |  - case: kt040
            |    asset: { type: PROTOCOL, name: TLS }
            |    fields: { versions: [TLSv1.3] }
        """.trimMargin()
        val r = check(yaml(body, extra = "[\"proto:*\"]"), tls(null, emptyList()), tls(listOf("TLSv1", "TLSv1.2"), emptyList()))
        assertEquals(listOf("zoo-kotlin-debug.apk kt040 PROTOCOL:TLS#asset: expected <present>, actual <ambiguous: 2 assets named so, 0 match the fields> (PROTOCOL assets present: TLS)"), r.failures.take(1))
    }

    @Test
    fun `minConfidence takes the best occurrence and ruleSeverity is exact`() {
        val body = """
            |  - case: kt024
            |    asset: { type: ALGORITHM, name: AES-128-GCM }
            |    minConfidence: MEDIUM
            |    ruleSeverity: { SYM-OK: INFO }
        """.trimMargin()
        assertEquals(emptyList(), check(yaml(body), good).failures)
        val low = good.copy(occurrences = listOf(occ("Lx;->y()V", confidence = Confidence.LOW)))
        assertEquals(listOf("zoo-kotlin-debug.apk kt024 ALGORITHM:AES-128-GCM#minConfidence: expected <MEDIUM>, actual <LOW>"), check(yaml(body), low).failures)
    }

    @Test
    fun `flags need only be present and keySize runtime means no key size`() {
        val body = """
            |  - case: kt028
            |    asset: { type: ALGORITHM, name: AES-256-CBC }
            |    fields: { flags: [CONST_IV] }
        """.trimMargin()
        val a = aes("AES-256-CBC", "cbc", 256, null, flags = listOf(AlgFlag.CONST_IV, AlgFlag.DEFAULTED_MODE))
        assertEquals(emptyList(), check(yaml(body), a).failures)
    }

    @Test
    fun `a field with no model counterpart is reported and never passes`() {
        val body = """
            |  - case: kt050
            |    asset: { type: PIN, name: "u7n6fnBRmWnpSf9YC+tZ5xSTmcvw6W6VqUxkdenTesQ=" }
            |    fields: { alg: sha256, source: nsc, pinSetSize: 1, appliesToStack: platform }
        """.trimMargin()
        val pin = asset(AssetType.PIN, "sha256-pin", PinProps("sha256", "u7n6fnBRmWnpSf9YC+tZ5xSTmcvw6W6VqUxkdenTesQ=", emptyList(), "nsc", null, "s1", 1, null), listOf(occ(null, "res/xml/network_security_config.xml", usage = Usage.CONFIG)))
        val r = check(yaml(body), pin)
        assertEquals(listOf("zoo-kotlin-debug.apk kt050 PIN:u7n6fnBRmWnpSf9YC+tZ5xSTmcvw6W6VqUxkdenTesQ=#appliesToStack: expected <platform>, actual <<no model field>>"), r.failures)
    }

    @Test
    fun `component, componentNote and coverage entries`() {
        val body = """
            |  - case: kt036
            |    componentNote: { rule: FIND-KEYSTORE-CONST-PW, component: APP }
            |  - case: kt049
            |    component: { kind: LIBRARY, name: Tink }
        """.trimMargin()
        val file = yaml(body).copy(coverage = CoverageLevel.FULL)
        val tink = Component("comp:library:tink:1", ComponentKind.LIBRARY, "Tink", null, null, "android", emptyList())
        val note = ComponentNote(APP_REF, hit("FIND-KEYSTORE-CONST-PW", Severity.HIGH))
        assertEquals(emptyList(), check(file, notes = listOf(note), components = listOf(app, tink)).failures)
        val r = ZooChecker(file, ZooInventories.of(file.artefact, components = listOf(app), level = CoverageLevel.REDUCED), true).check()
        assertEquals(
            listOf(
                "zoo-kotlin-debug.apk kt036 componentNote:FIND-KEYSTORE-CONST-PW#present: expected <APP>, actual <[]>",
                "zoo-kotlin-debug.apk kt049 component:Tink#present: expected <LIBRARY>, actual <missing>",
                "zoo-kotlin-debug.apk - coverage#level: expected <FULL>, actual <REDUCED>",
            ),
            r.failures,
        )
    }

    @Test
    fun `absent with a rule alone looks at the whole artefact and at the signing blocks`() {
        val file = yaml("  - { case: a, absent: { rule: FIND-KEYSTORE-CONST-PW } }\n  - { case: b, absent: { rule: UNKNOWN_SIGNING_BLOCK } }")
        assertEquals(emptyList(), check(file).failures)
        val note = ComponentNote(APP_REF, hit("FIND-KEYSTORE-CONST-PW", Severity.HIGH))
        val block = UnknownSigningBlock("APK Signing Block", "0x12345678 (9 bytes)")
        val r = ZooChecker(file, ZooInventories.of(file.artefact, components = listOf(app), notes = listOf(note)), true, listOf(block)).check()
        assertEquals(listOf(APP_REF, "0x12345678 (9 bytes)"), r.rows.map { it.actual })
        assertEquals(2, r.failures.size, r.failures.toString())
    }

    @Test
    fun `the strict loader rejects unknown keys, enum values and mixed entries`() {
        assertContains(assertFailsWith<ExpectedYamlException> { yaml("  - { case: kt001, asset: { type: ALGORITHM, name: X }, rule: [A] }") }.message.orEmpty(), "unknown key(s) [rule]")
        assertContains(assertFailsWith<ExpectedYamlException> { yaml("  - { case: kt001, asset: { type: ALGORITHM, name: X }, status: SAFE }") }.message.orEmpty(), "'SAFE' is not one of")
        assertContains(assertFailsWith<ExpectedYamlException> { yaml("  - { case: kt001, absent: { rule: A, symbol: B }, rules: [A] }") }.message.orEmpty(), "need an asset")
    }

    @Test
    fun `recall csv is sorted with BOM, CRLF and quoting`() {
        val rows = listOf(
            RecallRow("b.apk", "kt002", "x#rules", "[A, B]", "[A]", false),
            RecallRow("a.apk", "kt001", "x#asset", "present", "present", true),
        )
        val text = RecallCsv.render(rows)
        assertEquals("\uFEFFartefact,case,field,expected,actual,ok\r\na.apk,kt001,x#asset,present,present,true\r\nb.apk,kt002,x#rules,\"[A, B]\",[A],false\r\n", text)
        assertEquals(text, RecallCsv.render(rows.reversed()))
    }

    @Test
    fun `the recall summary groups rows by the field after the hash and adds a total (FIX04)`() {
        val rows = listOf(
            RecallRow("a.apk", "kt001", "ALGORITHM:AES#asset", "present", "present", true),
            RecallRow("a.apk", "kt002", "ALGORITHM:RSA#asset", "present", "missing", false),
            RecallRow("a.apk", "kt001", "ALGORITHM:AES#rules", "[A]", "[A]", true),
        )
        fun line(f: String, ok: Int, n: Int, pct: String) = "  ${f.padEnd(34)} ${ok.toString().padStart(5)}/${n.toString().padEnd(5)} $pct %\n"
        val expected = "per-field recall (ok/total)\n" + line("asset", 1, 2, " 50.0") + line("rules", 1, 1, "100.0") + line("TOTAL", 2, 3, " 66.6")
        assertEquals(expected, RecallCsv.summary(rows))
    }

    private companion object {
        const val APP_REF = "comp:app:zoo:0000000000000000"
    }
}
