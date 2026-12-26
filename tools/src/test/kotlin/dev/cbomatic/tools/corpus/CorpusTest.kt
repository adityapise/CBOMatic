package dev.cbomatic.tools.corpus

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import kotlin.io.path.createDirectories
import kotlin.io.path.name
import kotlin.io.path.readText
import kotlin.io.path.writeText
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

/** The checked-in corpus files and, on a fake corpus of two apps, the triage and report generators (DESIGN A.18). */
class CorpusTest {
    private val repo: Path = Paths.get(System.getProperty("cbomatic.repoRoot"))

    @Test
    fun `every row of fdroid csv has a hash and a licence`() {
        val apps = CorpusManifest.load(repo.resolve("corpus").resolve("fdroid.csv"))
        assertEquals(10, apps.size)
        assertEquals(3, apps.count { it.labelled })
        assertEquals(listOf("fluffychat"), apps.filter { it.flutter }.map { it.id })
        for (a in apps) {
            assertTrue(Regex("[0-9a-f]{64}").matches(a.sha256), a.id)
            assertTrue(a.licence.isNotBlank(), a.id)
            assertEquals("https://f-droid.org/repo/${a.fileName}", a.url)
        }
        assertEquals(apps.size, apps.map { it.sha256 }.distinct().size)
    }

    @Test
    fun `a row without licence or with a bad hash is refused`() {
        val head = CorpusManifest.COLUMNS.joinToString(",")
        val url = "https://f-droid.org/repo/a.b_1.apk"
        assertFailsWith<IllegalArgumentException> { CorpusManifest.parse("$head\na,a.b,1,$url,$SHA_A,,false,false,\n") }
        assertFailsWith<IllegalArgumentException> { CorpusManifest.parse("$head\na,a.b,1,$url,1234,MIT,false,false,\n") }
        assertFailsWith<IllegalArgumentException> { CorpusManifest.parse("id,sha256\na,$SHA_A\n") }
    }

    @Test
    fun `the label and triage files belong to the pinned APKs`() {
        val corpus = repo.resolve("corpus")
        for (app in CorpusManifest.load(corpus.resolve("fdroid.csv"))) {
            val triage = corpus.resolve("triage").resolve("${app.id}.yaml")
            assertTrue(Files.isRegularFile(triage), "${app.id}: no triage file")
            CorpusTriage.load(triage)
            if (app.labelled) {
                val labels = LabelFile.load(corpus.resolve("labels").resolve("${app.id}.expected.yaml"))
                assertEquals(app.sha256, labels.sha256, app.id)
                assertEquals(app.fileName, labels.artefact)
                assertTrue(labels.labels.isNotEmpty())
            }
        }
    }

    @Test
    fun `triage lists every hit of a labelled app and MEDIUM or above of the others`(@TempDir dir: Path) {
        val fake = fakeCorpus(dir)
        triage(fake)
        assertEquals(listOf("QV-RSA", "HASH-OK"), CorpusTriage.load(fake.triageFile("one")).map { it.ruleId })
        assertEquals(listOf("QV-RSA"), CorpusTriage.load(fake.triageFile("two")).map { it.ruleId })
        assertTrue(CorpusTriage.load(fake.triageFile("one")).all { it.verdict == null && it.note.isEmpty() })
    }

    @Test
    fun `a new triage run keeps the owner's verdicts`(@TempDir dir: Path) {
        val fake = fakeCorpus(dir)
        fake.triageFile("two").writeText(
            """
            - { bomRef: "alg:rsa:1", ruleId: "QV-RSA", verdict: FP, note: "say \"why\"" }
            - { bomRef: "alg:gone:1", ruleId: "WEAK-DES", verdict: TP, note: "" }
            - { bomRef: "alg:gone:2", ruleId: "WEAK-DES", verdict: "", note: "" }
            """.trimIndent(),
        )
        triage(fake)
        val expected = listOf(
            TriageEntry("alg:rsa:1", "QV-RSA", "FP", "say \"why\""),
            TriageEntry("alg:gone:1", "WEAK-DES", "TP", ""),
        )
        assertEquals(expected, CorpusTriage.load(fake.triageFile("two")))
        val first = fake.triageFile("two").readText()
        triage(fake)
        assertEquals(first, fake.triageFile("two").readText())
    }

    @Test
    fun `an unknown verdict is refused`(@TempDir dir: Path) {
        val file = dir.resolve("x.yaml").also { it.writeText("- { bomRef: a, ruleId: b, verdict: MAYBE, note: \"\" }\n") }
        assertFailsWith<IllegalArgumentException> { CorpusTriage.load(file) }
    }

    @Test
    fun `the report has the seven sections and counts the verdicts`(@TempDir dir: Path) {
        val fake = fakeCorpus(dir)
        fake.triageFile("one").writeText("- { bomRef: \"alg:rsa:1\", ruleId: \"QV-RSA\", verdict: TP, note: \"\" }\n")
        fake.triageFile("two").writeText("- { bomRef: \"alg:rsa:1\", ruleId: \"QV-RSA\", verdict: FP, note: \"\" }\n")
        val report = CorpusReport.render(fake.repo, fake.scans)
        assertEquals((1..7).toList(), Regex("(?m)^## (\\d)\\. ").findAll(report).map { it.groupValues[1].toInt() }.toList())
        assertContains(report, "| one | a.one_1.apk | $SHA_A | https://f-droid.org/repo/a.one_1.apk | MIT |")
        assertContains(report, "| keySize | 1/2 |")
        assertContains(report, "All files: 2 of 3 checks met (66.6%).")
        assertContains(report, "| QV-RSA | 2 | 1 | 1 | 0 | 0 | 50.0% |")
        assertContains(report, "| HASH-OK | 1 | 0 | 0 | 0 | 1 | - |")
        assertContains(report, "PENDING: owner verdicts for 1 of 3 hits")
        assertContains(report, "| one | 2/3 | scrypt | hit: QV-RSA |")
        assertContains(report, "| two | REDUCED | 61.10% | 4 | CODE-SHARE -> REDUCED: a \\| b |")
        assertContains(report, "| kt041 | keySize | getter | zoo.apk |")
        assertContains(report, "PENDING: timings of the reference inputs")
        assertContains(report, "| Pin database (CCADB snapshot) | 2026-12-19 |")
        assertEquals(report, CorpusReport.render(fake.repo, fake.scans))
        assertFalse(dir.name in report)
    }

    @Test
    fun `a scan of another file is refused`(@TempDir dir: Path) {
        val fake = fakeCorpus(dir)
        val summary = fake.scans.resolve("one").resolve("internal").resolve("summary.json")
        summary.writeText(summary.readText().replace(SHA_A, SHA_B))
        assertFailsWith<IllegalArgumentException> { CorpusReport.render(fake.repo, fake.scans) }
    }

    // ---- fake corpus ----

    private class Fake(val repo: Path, val scans: Path) {
        fun triageFile(id: String): Path = repo.resolve("corpus").resolve("triage").resolve("$id.yaml")
    }

    private fun triage(fake: Fake) = CorpusTriage.main(arrayOf(fake.repo.toString(), fake.scans.toString()))

    private fun fakeCorpus(dir: Path): Fake {
        val fake = Fake(dir.resolve("repo"), dir.resolve("scans"))
        val corpus = fake.repo.resolve("corpus")
        for (d in listOf("labels", "triage")) corpus.resolve(d).createDirectories()
        corpus.resolve("fdroid.csv").writeText(
            CorpusManifest.COLUMNS.joinToString(",") + "\n" +
                "one,a.one,1,https://f-droid.org/repo/a.one_1.apk,$SHA_A,MIT,false,true,x\n" +
                "two,a.two,2,https://f-droid.org/repo/a.two_2.apk,$SHA_B,GPL-3.0-only,true,false,\n",
        )
        corpus.resolve("labels").resolve("one.expected.yaml").writeText(
            """
            schemaVersion: 1
            artefact: a.one_1.apk
            sha256: $SHA_A
            expect:
              - asset: { type: ALGORITHM, name: RSA }
              - asset: { type: ALGORITHM, name: "<runtime>" }
                fields: { primitive: hash }
              - asset: { type: ALGORITHM, name: scrypt }
              - absent: { rule: QV-RSA }
            """.trimIndent(),
        )
        val fixtures = fake.repo.resolve("fixtures")
        fixtures.resolve("expected").createDirectories()
        fixtures.resolve("fixtures.lock").writeText("# agp=1\n$SHA_A  10  bin/zoo.apk\n$SHA_B  10  bin/zoo.mapping.txt\n")
        fixtures.resolve("expected").resolve("zoo.apk.expected.yaml")
            .writeText("schemaVersion: 1\nartefact: zoo.apk\nexpect: []\nknownMisses:\n  - { case: kt041, field: keySize, reason: getter }\n")
        val zoo = fake.repo.resolve("build").resolve("reports").resolve("zoo").createDirectories()
        zoo.resolve("recall.csv").writeText(
            "\uFEFFartefact,case,field,expected,actual,ok\nzoo.apk,1,ALGORITHM:AES#asset,present,present,true\n" +
                "zoo.apk,1,ALGORITHM:AES#keySize,128,128,true\nzoo.apk,2,ALGORITHM:AES#keySize,128,\"a, b\",false\n",
        )
        scan(fake.scans.resolve("one"), "a.one_1.apk", SHA_A, 0, "FULL", "100.00", "[]")
        scan(fake.scans.resolve("two"), "a.two_2.apk", SHA_B, 4, "REDUCED", "61.10", """[{"code":"CODE-SHARE","detail":"a | b","affects":"REDUCED"}]""")
        return fake
    }

    private fun scan(dir: Path, file: String, sha: String, exit: Int, level: String, share: String, signals: String) {
        val internal = dir.resolve("internal").createDirectories()
        internal.resolve("summary.json").writeText(
            """
            {"tool":{"version":"0.1.0","rulePack":"default 1","rulePackDate":"2027-01-22","pinDbDate":"2026-12-19","registryLastUpdated":"2026-02-24","identityScheme":1},
             "input":{"fileName":"$file","sha256":"$sha"},"run":{"asOf":"2026-12-22"},
             "coverage":{"level":"$level","codeBytesShare":"$share","signals":$signals},"exit":{"code":$exit,"reasons":[]}}
            """.trimIndent(),
        )
        internal.resolve("findings.csv").writeText(
            "\uFEFF\"# Generated, with a comma\"\r\nbomRef,Asset name,Severity,Rule ID,Owner,Evidence\r\n" +
                "alg:rsa:1,RSA,MEDIUM,QV-RSA,App,classes.dex\r\nalg:sha-256:1,SHA-256,INFO,HASH-OK,App,\"a, b\"\r\n" +
                ",block,INFO,UNKNOWN_SIGNING_BLOCK,,\r\n\r\n# F1: a footnote\r\n",
        )
        dir.resolve("submission").createDirectories().resolve("cbom.cdx.json").writeText(
            """
            {"components":[
              {"bom-ref":"alg:rsa:1","name":"RSA","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"pke"}}},
              {"bom-ref":"alg:runtime:1","name":"runtime","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"hash"}}},
              {"bom-ref":"comp:app:one:1","name":"scrypt"}]}
            """.trimIndent(),
        )
    }

    private companion object {
        val SHA_A = "a".repeat(64)
        val SHA_B = "b".repeat(64)
    }
}
