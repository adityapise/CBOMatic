package dev.cbomatic.outputs.rbi

import dev.cbomatic.api.Severity
import dev.cbomatic.api.RsaToday
import dev.cbomatic.api.ActionOwner
import dev.cbomatic.api.AssetType
import dev.cbomatic.api.Component
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.Inventory
import dev.cbomatic.api.KeyTemplateProps
import dev.cbomatic.api.ModelOrder
import dev.cbomatic.api.ProtocolProps
import dev.cbomatic.api.QuantumStatus
import dev.cbomatic.api.Status
import dev.cbomatic.api.Usage
import dev.cbomatic.outputs.DefaultOutputSuite
import dev.cbomatic.outputs.Fx
import dev.cbomatic.outputs.TestCsv
import dev.cbomatic.outputs.Utf8Out
import dev.cbomatic.outputs.csv.OutputContext
import dev.cbomatic.outputs.csv.Table9Rows
import org.junit.jupiter.api.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class RbiCsvTest {
    private val layout = RbiLayout.DEFAULT
    private val fields = layout.annexIII.domains.flatMap { it.fields }.map { it.name }
    private val questions = layout.annexV.areas.flatMap { it.questions }

    private fun annexIII(ctx: OutputContext) = TestCsv.parse(Utf8Out.bytes { RbiCsv.writeAnnexIII(ctx, Table9Rows(ctx), SERIAL, it) })
    private fun annexV(ctx: OutputContext) = TestCsv.parse(Utf8Out.bytes { RbiCsv.writeAnnexV(ctx, Table9Rows(ctx), it) })

    /** Metadata name to value, and the asset rows as field name to cell. */
    private fun metadata(rows: List<List<String>>) = rows.drop(rows.indexOfFirst { it == listOf("Field", "Value") } + 1).takeWhile { it.isNotEmpty() }.associate { it[0] to it[1] }

    private fun assets(rows: List<List<String>>): List<Map<String, String>> {
        val at = rows.indexOfFirst { it.firstOrNull() == fields.first() }
        return rows.drop(at + 1).takeWhile { it.isNotEmpty() }.map { rows[at].zip(it).toMap() }
    }

    private fun questionRows(rows: List<List<String>>) = rows.drop(rows.indexOfFirst { it.firstOrNull() == "Sr. No." } + 1)

    private fun evidence(rows: List<List<String>>) = questionRows(rows).associate { it[0].toInt() to it[3] }

    private companion object {
        const val SERIAL = "urn:uuid:00000000-0000-4000-8000-000000000001"
    }

    private fun empty(level: CoverageLevel = CoverageLevel.FULL): Inventory = Fx.inventory(assets = emptyList(), level = level, notes = emptyList()).copy(components = listOf(Fx.APP))

    @Test
    fun `the layout has 7 and 32 fields in 7-7-6-5-7 and questions 1-8 and 10-19`() {
        assertEquals(7, layout.annexIII.metadata.size)
        assertEquals(listOf(7, 7, 6, 5, 7), layout.annexIII.domains.map { it.fields.size })
        assertEquals(32, fields.toSet().size)
        assertEquals((1..8) + (10..19), questions.map { it.number })
        assertEquals(listOf("A", "B", "C", "D", "E", "F"), layout.annexV.areas.map { it.letter })
    }

    @Test
    fun `Annex III has the notice first, the metadata rows and one row per listed asset`() {
        val ctx = Fx.ctx()
        val rows = annexIII(ctx)
        assertContains(rows[0].single(), "Layout based on Annex III of the RBI committee report \"${layout.source.title}\"")
        assertContains(rows[0].single(), "Not an RBI form, and without RBI approval.")
        assertContains(rows[2].single(), "quantum-weakened")
        assertContains(rows[3].single(), "Field layout is based on an RBI committee report; CBOMatic is not affiliated with")
        assertTrue(rows.flatten().none { "CERT-In Technical" in it || it.startsWith("# F") }, "no CERT-In layout sentence, no footnotes")
        assertEquals(SERIAL, metadata(rows)["CBOM Reference ID"])
        assertEquals(layout.annexIII.metadata.map { it.name }, metadata(rows).keys.toList())
        assertEquals(fields + RbiCsv.BOM_REF + "[CBOMatic] Coverage", rows.first { it.firstOrNull() == fields.first() })
        val table9 = Table9Rows(ctx)
        val expected = dev.cbomatic.outputs.csv.Table9Group.entries.flatMap { g -> table9.rows(g).map { it.asset.bomRef } }
        assertEquals(expected, assets(rows).map { it.getValue(RbiCsv.BOM_REF) })
        assets(rows).forEach { row -> row.forEach { (k, v) -> assertTrue(v.isNotBlank(), "$k is blank") } }
        metadata(rows).values.forEach { assertTrue(it.isNotBlank()) }
    }

    @Test
    fun `scan values, bank fields and vendor fields`() {
        val rows = assets(annexIII(Fx.ctx())).associateBy { it.getValue(RbiCsv.BOM_REF) }
        val rsa = rows.getValue(Fx.RSA)
        assertEquals("Bank to complete", rsa["Asset ID"])
        assertEquals("Example Bank", rsa["System / Application Name"])
        assertEquals("1024 bits", rsa["Key Size / Security Parameters"])
        assertEquals("Quantum-vulnerable", rsa["Quantum Vulnerability Status"])
        assertEquals("Not visible in an app; vendor to confirm", rsa["Certification Status"])
        assertEquals("Bank to complete", rsa["Migration Priority"])
        assertEquals("Vendor to confirm", rsa["Target Migration Date"])
        assertEquals("Yet to be assessed", rows.getValue(Fx.HOSTILE)["Quantum Vulnerability Status"])
        val tls = rows.getValue(Fx.TLS_EXPLICIT)
        assertContains(tls.getValue("Protocol and Version"), "1.2, 1.3 (configured in the app)")
        assertContains(tls.getValue("Cipher Suite"), "Negotiated suite: Not visible in an app")
        assertEquals("Not visible in an app", rows.getValue(Fx.TLS_DEFAULT)["Cipher Suite"])
        assertContains(rows.getValue(Fx.SIGNER).getValue("Certificate Details"), "CN=Example Bank")
    }

    @Test
    fun `a value set at runtime is not printed as a value`() {
        val props = ProtocolProps("tls", "platform", listOf("runtime"), null, null, listOf("runtime"), null, null, null, emptyList(), emptyList(), "platform")
        val tls = Fx.asset(Fx.TLS_EXPLICIT, AssetType.PROTOCOL, props, listOf(Fx.occ("classes.dex")))
        val row = assets(annexIII(Fx.ctx(Fx.inventory(assets = listOf(tls))))).single()
        assertEquals("TLS: Not determined by the scan; vendor to confirm", row["Protocol and Version"])
        assertEquals("Not determined by the scan; vendor to confirm. Negotiated suite: Not visible in an app", row["Cipher Suite"])
    }

    @Test
    fun `an unresolved algorithm never prints the bare word runtime`() {
        val alg = Fx.asset(Fx.AES, AssetType.ALGORITHM, Fx.alg(null, "runtime", "runtime", "unknown", mode = "unknown"), listOf(Fx.occ("classes.dex")), status = Status.WEAK_NOW)
        val keyProps = KeyTemplateProps("auth", null, "observed", listOf("runtime"), listOf("runtime"), listOf("runtime"), emptyList(), null, null, null, null)
        val key = Fx.asset(Fx.KEYDEF, AssetType.KEY_TEMPLATE, keyProps, listOf(Fx.occ("classes.dex")))
        val ctx = Fx.ctx(Fx.inventory(assets = listOf(alg, key)))
        val rows = assets(annexIII(ctx)).associateBy { it.getValue(RbiCsv.BOM_REF) }
        assertEquals("Not determined by the scan; vendor to confirm", rows.getValue(Fx.AES)["Algorithm and Variant"])
        assertEquals("Not determined by the scan; vendor to confirm", rows.getValue(Fx.AES)["Mode and Padding"])
        assertEquals("Not determined by the scan; vendor to confirm", rows.getValue(Fx.KEYDEF)["Mode and Padding"])
        assertEquals("Not determined by the scan; vendor to confirm", rows.getValue(Fx.KEYDEF)["Usage Context"])
        assertContains(evidence(annexV(ctx)).getValue(4), "(algorithm not determined)")
        (annexIII(ctx) + annexV(ctx)).flatten().filter { !it.startsWith("#") }.forEach { assertTrue("runtime" !in it, it) }
    }

    @Test
    fun `PQC in a library only, in the app, in both and in unattributed code`() {
        val unknown = Component("comp:unattributed:x:0000000000000007", ComponentKind.UNATTRIBUTED, "unattributed", null, null, "android", emptyList())
        val app = "PQC or hybrid seen in the app's own code, configuration or signature in the analysed part"
        val none = "No use of PQC by the app seen in the analysed part"
        val contained = "Contained in bundled or unattributed code, use by the app not seen: ML-KEM-768."
        val cases = mapOf(
            "library" to listOf(Fx.occ("a.so", Fx.NATIVE, Usage.CONFIG)),
            "app" to listOf(Fx.occ("classes.dex")),
            "mixed" to listOf(Fx.occ("a.so", Fx.NATIVE, Usage.CONFIG), Fx.occ("classes.dex")),
            "unattributed" to listOf(Fx.occ("classes.dex", unknown)),
            "app capability" to listOf(Fx.occ("a.so", Fx.NATIVE, Usage.CONFIG), Fx.occ("classes.dex", usage = Usage.CAPABILITY)),
        )
        for ((case, occurrences) in cases) {
            val byApp = case == "app" || case == "mixed"
            val alg = Fx.asset(Fx.MLKEM, AssetType.ALGORITHM, Fx.alg("ML-KEM-768", "ML-KEM-768", "ML-KEM", "kem"), occurrences.sortedWith(ModelOrder.occurrence), quantum = QuantumStatus.PQC)
            val inv = Fx.inventory(assets = listOf(alg)).copy(components = listOf(Fx.APP, Fx.NATIVE, unknown).sortedBy { it.ref })
            val ctx = Fx.ctx(inv)
            val cell = assets(annexIII(ctx)).single().getValue("PQC / Hybrid Compatibility")
            val e = evidence(annexV(ctx))
            if (byApp) {
                assertEquals("PQC seen in the app's own code, configuration or signature; compatibility to be confirmed by the vendor", cell, case)
                assertContains(e.getValue(3), "PQC: 1;")
                listOf(4, 5).forEach { assertContains(e.getValue(it), app) }
                assertTrue("Contained in" !in e.getValue(5), case)
            } else {
                assertTrue(cell.startsWith("Contained in bundled or unattributed code; use by the app was not seen in the analysed part"), "$case: $cell")
                assertContains(e.getValue(3), "PQC: 1 (1 only in bundled or unattributed code)")
                listOf(4, 5).forEach { assertContains(e.getValue(it), none); assertContains(e.getValue(it), contained) }
            }
        }
    }

    @Test
    fun `a real name that says runtime stays as it is`() {
        val props = KeyTemplateProps("runtime-key", 256, "observed", listOf("sign"), emptyList(), emptyList(), emptyList(), null, null, null, null)
        val key = Fx.asset(Fx.KEYDEF, AssetType.KEY_TEMPLATE, props, listOf(Fx.occ("classes.dex")))
        val row = assets(annexIII(Fx.ctx(Fx.inventory(assets = listOf(key))))).single()
        assertContains(row.getValue("Cryptographic Asset Type"), "runtime-key")
    }

    @Test
    fun `each library is named once, with its file`() {
        val dex = Component("comp:library:sqlcipher:0000000000000004", ComponentKind.LIBRARY, "SQLCipher", null, null, "android", emptyList())
        val so = Component("comp:native_lib:sqlcipher:0000000000000005", ComponentKind.NATIVE_LIB, "SQLCipher (libsqlcipher.so)", null, null, "native", emptyList())
        val file = Component("comp:native_lib:libsqlcipher-so:0000000000000006", ComponentKind.NATIVE_LIB, "libsqlcipher.so", null, null, "native", emptyList())
        val inv = Fx.inventory(notes = emptyList()).copy(components = listOf(Fx.APP, dex, so, file).sortedBy { it.ref })
        assertContains(evidence(annexV(Fx.ctx(inv))).getValue(2), ": SQLCipher (libsqlcipher.so). Components")
    }

    @Test
    fun `without a CBOM the reference is left to the vendor`() {
        val ctx = Fx.ctx()
        val rows = TestCsv.parse(Utf8Out.bytes { RbiCsv.writeAnnexIII(ctx, Table9Rows(ctx), null, it) })
        assertEquals("Vendor to confirm (no cbom.cdx.json was written in this run)", metadata(rows)["CBOM Reference ID"])
    }

    @Test
    fun `declared values say declared`() {
        val rows = annexIII(Fx.ctx())
        val secret = assets(rows).first { it[RbiCsv.BOM_REF] == Fx.SECRET }
        assertEquals("Example Fintech Pvt Ltd (declared)", secret["System Owner / Vendor"])
        assertContains(secret.getValue("Key Management and Rotation"), "key ID auth_key (declared); rotation: Vendor to confirm")
    }

    @Test
    fun `a signer that only the APK file makes weak says so`() {
        val rsa = Fx.allAssets().single { it.bomRef == Fx.RSA }.copy(
            ruleHits = listOf(Fx.hit("FIND-JANUS-POLYGLOT", Severity.CRITICAL, ActionOwner.VENDOR_NOW)), rsaToday = RsaToday.FINE_TODAY,
        )
        val item4 = evidence(annexV(Fx.ctx(Fx.inventory(listOf(rsa))))).getValue(4)
        assertContains(item4, "(because of the APK file, not the algorithm)")
        // A custom pack can rate the QV rule weak: then it is the algorithm as well.
        val weakQv = rsa.copy(
            ruleHits = rsa.ruleHits + Fx.hit("QV-RSA", Severity.HIGH, ActionOwner.VENDOR_NOW), rsaToday = RsaToday.WEAK_TODAY,
        )
        assertTrue("not the algorithm" !in evidence(annexV(Fx.ctx(Fx.inventory(listOf(weakQv))))).getValue(4))
        // Not only for RSA.
        assertContains(evidence(annexV(Fx.ctx(Fx.inventory(listOf(rsa.copy(rsaToday = null)))))).getValue(4), "not the algorithm)")
    }

    @Test
    fun `Annex V numbers as RBI, gives evidence for 1-5 and 16 only and never answers`() {
        val rows = annexV(Fx.ctx())
        assertContains(rows[0].single(), "Layout based on Annex V of the RBI committee report")
        val data = questionRows(rows)
        assertTrue(rows.flatten().none { it.startsWith("# F") })
        assertEquals(questions.map { listOf(it.number.toString(), it.area, it.question) }, data.map { it.take(3) })
        assertEquals(setOf("Vendor to confirm"), data.map { it[4] }.toSet())
        assertEquals(setOf(1, 2, 3, 4, 5, 16), evidence(rows).filterValues { it != "Not visible in an app" }.keys)
        assertContains(evidence(rows).getValue(2), "okhttp 4.12.0")
        assertContains(evidence(rows).getValue(4), "RSA-1024")
        assertContains(evidence(rows).getValue(5), "No use of PQC by the app seen in the analysed part (coverage: FULL")
        assertContains(evidence(rows).getValue(5), "Contained in bundled or unattributed code, use by the app not seen: ML-KEM-768.")
    }

    @Test
    fun `MINIMAL coverage is in every asset row and every not-found text`() {
        val ctx = Fx.ctx(Fx.inventory(level = CoverageLevel.MINIMAL))
        val rows = annexIII(ctx)
        assets(rows).forEach {
            assertEquals("MINIMAL", it["[CBOMatic] Coverage"])
            assertContains(it.getValue("PQC / Hybrid Compatibility"), "in the analysed part (coverage: MINIMAL, 97.40%")
        }
        assertContains(metadata(rows).getValue("Inventory Scope"), "Coverage: MINIMAL")
        (1..5).plus(16).forEach { assertContains(evidence(annexV(ctx)).getValue(it), "MINIMAL") }
    }

    @Test
    fun `no assets gives one row that says so, with no blank cell`() {
        for (level in CoverageLevel.entries) {
            val ctx = Fx.ctx(empty(level))
            val row = assets(annexIII(ctx)).single()
            row.forEach { (k, v) -> assertTrue(v.isNotBlank(), "$k is blank") }
            assertContains(row.getValue("Algorithm and Variant"), "found in the analysed part (coverage: $level")
            val e = evidence(annexV(ctx))
            assertContains(e.getValue(3), "No cryptographic asset found in the analysed part")
            assertContains(e.getValue(4), "No asset rated weak by CBOMatic's rules (WEAK_NOW) in the analysed part")
            assertContains(e.getValue(2), "No libraries found in the analysed part")
        }
    }

    @Test
    fun `hostile strings stay one cell and never start a formula`() {
        val ctx = Fx.ctx().copy(appLabel = "=cmd|' /C calc'!A0,\"x\"\n+1")
        for (rows in listOf(annexIII(ctx), annexV(ctx))) {
            rows.flatten().forEach { assertTrue(it.isEmpty() || it[0] !in "=+-@\t\r", "formula: $it") }
        }
        assertEquals("'=cmd|' /C calc'!A0,\"x\"\r\n+1", assets(annexIII(ctx)).first()["System / Application Name"])
    }

    @Test
    fun `only RBI's questions 12 and 17 say quantum-safe, and no other banned word is ours`() {
        val banned = Regex("(?i)quantum[-\\s]+safe|compliant|certified|approved")
        assertEquals(listOf(12, 17), questions.filter { banned.containsMatchIn(it.question) }.map { it.number })
        val quoted = questions.map { it.question }.toSet()
        for (ctx in listOf(Fx.ctx(), Fx.ctx(empty(CoverageLevel.MINIMAL)))) {
            (annexIII(ctx) + annexV(ctx)).flatten().filter { it !in quoted }.forEach { assertTrue(!banned.containsMatchIn(it), it) }
        }
    }

    @Test
    fun `rbi is opt-in and owned`() {
        assertTrue(DefaultOutputSuite.RBI !in DefaultOutputSuite.FORMATS)
        assertTrue(DefaultOutputSuite().ownedFiles.containsAll(listOf("internal/rbi-annex-iii.csv", "internal/rbi-annex-v.csv")))
    }
}
