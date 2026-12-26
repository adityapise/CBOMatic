package dev.cbomatic.cli

import dev.cbomatic.fixtures.ZipBuilder
import dev.cbomatic.outputs.csv.StrictCsv
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipFile
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.io.TempDir

/** §10 #9 feature tests on the demo bank app, through the installed launcher: supplement, SDK in a host app, AAB signer. */
class FeatureEndToEndTest {
    @TempDir
    lateinit var dir: Path

    /** The outputs of one scan. */
    private inner class Result(private val folder: String, val run: InstalledCli.Run) {
        val out: Path = dir.resolve(folder)
        val cbom by lazy { CbomView(out.resolve("submission/cbom.cdx.json")) }
        val summary by lazy { SummaryView.read(out.resolve("internal/summary.json")) }
        val readMe: String get() = text("READ-ME-FIRST.txt")

        fun text(file: String): String = Files.readString(out.resolve(file))

        /** The data rows of a CSV file as column name to cell. */
        fun rows(file: String): List<Map<String, String>> {
            val all = StrictCsv.parse(Files.readAllBytes(out.resolve(file)))
            return all.subList(3, all.indexOf(emptyList())).map { all[2].zip(it).toMap() }
        }

        /** `certin-product.csv`: element to (value, source). */
        val product: Map<String, Pair<String, String>>
            get() = rows("submission/certin-product.csv").associate { it.getValue("Element") to (it.getValue("Value") to it.getValue("[CBOMatic] Source")) }

        /** The `[F3]` lines of READ-ME-FIRST.txt that start with [bomRef]. */
        fun openItems(bomRef: String): Int = readMe.lines().count { it.startsWith("  $bomRef  ") && it.endsWith("[F3]") }
    }

    private fun scan(input: Path, folder: String, vararg options: String): Result {
        val run = InstalledCli(dir).run("scan", input.toString(), "-o", folder, "--reproducible", "--as-of", "2027-04-16", *options)
        assertEquals(0, run.code, run.stderr)
        InstalledCli.assertResultLine(run.resultLine(), 0, "$folder/READ-ME-FIRST.txt")
        return Result(folder, run)
    }

    // ---- supplement (§8.9) -----------------------------------------------------------------------------------------

    @Test
    fun `supplement - conflict, orphaned entry, and hand-filled values survive every re-run`() {
        val first = scan(demoApk, "first", *FULL_COLUMNS)
        val alias = first.cbom.component(ALIAS).getValue("bom-ref").jsonPrimitive.content
        assertEquals(4, first.openItems(APP_KEY), "id, state and both dates are open in the first scan")
        val file = dir.resolve("supplement.yaml")
        Files.writeString(
            file,
            """
            schemaVersion: 1
            product:
              supplier: "Example Fintech Pvt Ltd"
              license: "Proprietary"
            assets:
              - bomRef: "$alias"
                id: "another_alias"
              - bomRef: "$APP_KEY"
                id: "payload-key-2026"
                state: active
                creationDate: 2026-11-01T05:30:00+05:30
                activationDate: 2026-11-02T00:00:00Z
              - bomRef: "$ORPHAN"
                state: deactivated
            """.trimIndent() + "\n",
        )
        val bytes = Files.readAllBytes(file)

        val filled = scan(demoApk, "filled", "--supplement", file.toString(), *FULL_COLUMNS)
        assertFilled(filled, alias)

        // The same file again, into the same folder: nothing differs.
        val before = OutputTree.read(filled.out)
        val again = scan(demoApk, "filled", "--supplement", file.toString(), "--force", *FULL_COLUMNS)
        assertNull(before.difference(OutputTree.read(again.out)))

        // The next release of the app has other bytes and one more class; the bomRefs, and so the values, are the same.
        val release = demoWith("next.apk", "classes2.dex", BaseApp.dexWith("Ldev/droidcbom/demobank/New;"))
        val next = scan(release, "next", "--supplement", file.toString(), *FULL_COLUMNS)
        assertTrue("WEAK-DES" in next.text("internal/findings.csv"), "the new class is in the scan")
        assertFilled(next, alias)
        assertTrue(bytes.contentEquals(Files.readAllBytes(file)), "the supplement file is never written")
    }

    private fun assertFilled(r: Result, alias: String) {
        val keys = r.rows("submission/certin-keys.csv").associateBy { it.getValue("[CBOMatic] bomRef") }
        // CONFLICT: the observed alias stays, the declared one is reported.
        val template = keys.getValue(alias)
        assertEquals(ALIAS to "conflict", template.getValue("id") to template.getValue("[CBOMatic] Source"))
        val conflicts = r.rows("internal/findings.csv").filter { it["Rule ID"] == "SUPPLEMENT-CONFLICT" }
        assertEquals(listOf(alias to "MEDIUM"), conflicts.map { it.getValue("bomRef") to it.getValue("Severity") })
        val material = r.cbom.component(ALIAS).getValue("cryptoProperties").jsonObject.getValue("relatedCryptoMaterialProperties").jsonObject
        assertEquals(ALIAS, material.getValue("id").jsonPrimitive.content)
        assertEquals("conflict", r.cbom.property(r.cbom.component(ALIAS), "provenance:relatedCryptoMaterialProperties.id"))

        // Declared values, dates in UTC, and no open item left for this key.
        val key = keys.getValue(APP_KEY)
        assertEquals(
            listOf("payload-key-2026", "active", "2026-11-01T00:00:00Z", "2026-11-02T00:00:00Z", "observed+declared"),
            listOf("id", "state", "Creation Date", "Activation Date", "[CBOMatic] Source").map { key.getValue(it) },
        )
        val component = r.cbom.components.single { it["bom-ref"]?.jsonPrimitive?.content == APP_KEY }
        assertEquals("declared", r.cbom.property(component, "provenance:relatedCryptoMaterialProperties.state"))
        assertEquals(0, r.openItems(APP_KEY))
        assertEquals("Example Fintech Pvt Ltd" to "declared", r.product.getValue("Vendor & Origin Information"))
        assertEquals("Proprietary" to "declared", r.product.getValue("License Information"))

        // Orphaned entry.
        assertTrue("CBM-W006 - an entry in your supplement file matches nothing in this scan: $ORPHAN. " in r.run.stderr, r.run.stderr)
        assertTrue("CBM-W006" in r.summary.warnings)
        assertTrue("ORPHANED SUPPLEMENT ENTRIES (1)\n  $ORPHAN  (no matching asset in this scan)\n" in r.readMe, r.readMe)
        assertFalse(ORPHAN in r.text("submission/cbom.cdx.json"), "an orphan is not an asset")
    }

    // ---- SDK in a host app (§5.8) ------------------------------------------------------------------------------------

    @Test
    fun `subject-packages - the bundled SDK is the subject, the host app stays`() {
        // The SDK uses DES, which nothing in the demo bank app does.
        val host = demoWith("host.apk", "classes2.dex", BaseApp.dexWith("Lcom/paykit/sdk/PayKit;"))
        val sdk = arrayOf("--subject-packages", "com.paykit.sdk", "--subject-name", "PayKit", "--subject-version", "4.2.0")

        val plain = scan(host, "plain")
        assertEquals("application" to "UNATTRIBUTED", plain.cbom.subjectType to owner(plain, SDK_ALGORITHM))
        assertFalse(SDK_TEXT in plain.readMe)

        val marked = scan(host, "marked", *sdk)
        assertEquals("SDK_UNDER_ANALYSIS", owner(marked, SDK_ALGORITHM))
        assertEquals("APP", owner(marked, HOST_ALGORITHM))
        assertEquals(assets(plain), assets(marked), "marking drops nothing")
        assertSdkSubject(marked)

        val only = scan(host, "only", *sdk, "--subject-only")
        assertEquals(setOf(SDK_ALGORITHM), assets(only))
        assertSdkSubject(only)
        val algorithms = only.rows("submission/certin-algorithms.csv")
        assertEquals(listOf(SDK_ALGORITHM), algorithms.map { it.getValue("Name") })
        for (group in listOf("Keys", "Protocols", "Certificates")) {
            val row = only.rows("submission/certin-${group.lowercase()}.csv").single()
            assertTrue(row.getValue("Name").startsWith("No $group found in analysed code (coverage: "), row.toString())
        }
        // The host app and its libraries stay as components without assets.
        val kinds = only.cbom.components.mapNotNull { only.cbom.property(it, "owner") }.toSet()
        assertTrue(kinds.containsAll(setOf("APP", "LIBRARY", "SDK_UNDER_ANALYSIS")), kinds.toString())
    }

    private fun assertSdkSubject(r: Result) {
        val subject = r.cbom.subject
        assertEquals(listOf("library", "PayKit", "4.2.0"), listOf("type", "name", "version").map { subject.getValue(it).jsonPrimitive.content })
        assertEquals("com.paykit.sdk", r.cbom.property(subject, "subjectPackages"))
        assertEquals("dev.droidcbom.demobank", r.cbom.property(subject, "hostAppId"))
        assertEquals(listOf("PayKit", "4.2.0"), listOf("Model Name", "Version").map { r.product.getValue(it).first })
        for (file in listOf("READ-ME-FIRST.txt", "internal/report.md", "internal/report.html", "submission/submission.html")) {
            assertTrue(SDK_TEXT in r.text(file), "$file has no SDK-in-host note")
        }
    }

    private fun owner(r: Result, asset: String): String? = r.cbom.property(r.cbom.component(asset), "owner")

    private fun assets(r: Result): Set<String> = r.cbom.components.filter { "cryptoProperties" in it }.map { it.getValue("name").jsonPrimitive.content }.toSet()

    // ---- AAB upload certificate (§5.4) --------------------------------------------------------------------------------

    @Test
    fun `AAB - the signer is the upload key, the app-signing certificate is open until declared`() {
        val aab = scan(ZooFixtures.bin.resolve("demo-bank-r8.aab"), "aab")
        val signer = aab.product.getValue(SCANNED_SIGNER).first
        assertTrue(signer.matches(Regex("[0-9a-f]{64}")), signer)
        val certificate = aab.rows("submission/certin-certificates.csv").single { it.getValue("Name").startsWith("apk-") }
        assertEquals("apk-upload-signer:${signer.take(16)}", certificate["Name"])
        assertEquals("rsa", certificate["Certificate Extension"], "a file of the bundle, not the APK Signing Block")
        assertEquals("CN=droidcbom zoo release test key", certificate["Subject Name"])
        assertEquals(listOf(SIGNER_KEY), aab.keysOfKind("upload key (not the app-signing key)"))
        assertEquals(emptyList(), aab.keysOfKind("signing key"))
        assertEquals("not visible in the app binary [F3]" to "", aab.product.getValue(APP_SIGNING))
        assertEquals(signer, aab.cbom.property(aab.cbom.subject, "signerCert:upload-key"))
        assertEquals("not-in-artefact", aab.cbom.property(aab.cbom.subject, "unobservable:appSigningCertSha256"))
        assertTrue(aab.rows("internal/findings.csv").none { it.getValue("Rule ID").startsWith("SIGN-") }, "no APK signing rule on a bundle")

        val declared = scan(ZooFixtures.bin.resolve("demo-bank-r8.aab"), "declared", "--app-signing-cert-sha256", List(32) { "AB" }.joinToString(":"))
        assertEquals("ab".repeat(32) to "declared", declared.product.getValue(APP_SIGNING))
        assertEquals(signer, declared.product.getValue(SCANNED_SIGNER).first)
        assertEquals("declared", declared.cbom.property(declared.cbom.subject, "provenance:appSigningCertSha256"))

        // The APK of the same app has a real signer.
        val apk = scan(demoApk, "apk")
        val apkSigner = apk.product.getValue(SCANNED_SIGNER).first
        val row = apk.rows("submission/certin-certificates.csv").single { it.getValue("Name").startsWith("apk-") }
        assertEquals("apk-signer:${apkSigner.take(16)}", row["Name"])
        assertEquals("n/a (embedded in APK Signing Block) [F6]", row["Certificate Extension"])
        assertEquals(listOf(SIGNER_KEY), apk.keysOfKind("signing key"))

        // §5.4: the PQ sentence stands next to the app-signing certificate status, for the bundle only.
        for (file in listOf("READ-ME-FIRST.txt", "internal/report.md", "internal/report.html", "submission/submission.html")) {
            assertTrue("in the supplement file. $PQ_SENTENCE" in aab.text(file), file)
            assertTrue("(declared). $PQ_SENTENCE" in declared.text(file), file)
            assertFalse(PQ_SENTENCE in apk.text(file), file)
        }
    }

    @Test
    fun `the native demo bank app is not called a Cordova app`() {
        val apk = scan(demoApk, "native")
        for (file in listOf("READ-ME-FIRST.txt", "internal/report.md", "internal/report.html", "internal/summary.json", "submission/submission.html", "submission/cbom.cdx.json")) {
            assertFalse("cordova" in apk.text(file).lowercase(), file)
        }
        assertFalse("cordova" in apk.run.stderr.lowercase(), apk.run.stderr)
    }

    private fun Result.keysOfKind(kind: String): List<String> =
        rows("submission/certin-keys.csv").filter { it["[CBOMatic] Key kind"] == kind }.map { it.getValue("Name") }

    // ---- inputs --------------------------------------------------------------------------------------------------------

    private val demoApk: Path = ZooFixtures.bin.resolve("demo-bank-r8-universal.apk")

    /** The demo bank app plus the entry [name] (its APK Signing Block is lost, as in any repackaged file). */
    private fun demoWith(fileName: String, name: String, bytes: ByteArray): Path {
        val zip = ZipBuilder()
        ZipFile(demoApk.toFile()).use { z -> z.entries().asSequence().forEach { e -> zip.add(e.name, z.getInputStream(e).use { it.readAllBytes() }) } }
        return Files.write(dir.resolve(fileName), zip.add(name, bytes).build())
    }

    private companion object {
        const val ALIAS = "demobank_auth"
        const val SIGNER_KEY = "RSA-3072-public-key"
        const val PQ_SENTENCE = "PQ signing is a Play App Signing setting, not visible in the bundle."

        /** A public key in the demo app itself; the signer's key goes with the signing block that [demoWith] drops. */
        const val APP_KEY = "key:rsa-2048-public-key:9540a97ae3bc1b3b"
        val FULL_COLUMNS = arrayOf("--submission-columns", "full")
        const val ORPHAN = "keydef:retired-key:0123456789abcdef"
        const val SDK_ALGORITHM = "DES-CBC"
        const val HOST_ALGORITHM = "AES-ECB"
        const val SCANNED_SIGNER = "[CBOMatic] Scanned signer certificate SHA-256"
        const val APP_SIGNING = "[CBOMatic] App-signing certificate SHA-256"
        const val SDK_TEXT = "SDK scanned inside a host app; code paths the host does not include are not analysed."
    }
}
