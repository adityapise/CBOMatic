package dev.cbomatic.outputs.csv

import dev.cbomatic.outputs.Fx
import dev.cbomatic.outputs.M0Fields
import dev.cbomatic.outputs.TestCsv
import kotlin.test.assertEquals
import org.junit.jupiter.api.Test

class ProductCsvTest {
    private val f3 = "not visible in the app binary [F3]"

    @Test
    fun `header and element rows follow A7 and Table 8 from M0-13`() {
        val rows = TestCsv.parse(ProductCsv.write(Fx.ctx()))
        assertEquals(listOf("Element", "Value", "[CBOMatic] Source", "[CBOMatic] Coverage"), rows[2])
        val labels = TestCsv.data(rows).map { it[0] }
        assertEquals(M0Fields.table8 + "List" + CsvLayout.PRODUCT_IDENTITY_ROWS, labels)
        assertEquals(
            listOf(
                "List", "[CBOMatic] Package name", "[CBOMatic] versionName", "[CBOMatic] versionCode", "[CBOMatic] Artefact SHA-256",
                "[CBOMatic] Scanned signer certificate SHA-256", "[CBOMatic] App-signing certificate SHA-256", "[CBOMatic] Artefact role",
            ),
            labels.drop(11),
        )
    }

    @Test
    fun `values, sources and coverage`() {
        val data = TestCsv.data(TestCsv.parse(ProductCsv.write(Fx.ctx())))
        val list = "'=HYPERLINK(\"http://x.example\",\"a,b\") (UNKNOWN), AES-256-GCM (QUANTUM_RESISTANT), " +
            "RSA-1024 (WEAK_NOW; QUANTUM_VULNERABLE), SHA256withRSA (QUANTUM_VULNERABLE)"
        assertEquals(
            listOf(
                listOf("Model Name", "Example Bank", "observed", "FULL"),
                listOf("Version", "4.2.0 (420)", "observed", "FULL"),
                listOf("Vendor & Origin Information", "Example Fintech Pvt Ltd; origin: India", "declared", "FULL"),
                listOf("License Information", f3, "", "FULL"),
                listOf("Cryptographic Asset", "Algorithms: 4; Keys: 4; Protocols: 2; Certificates: 2 (see certin-*.csv)", "observed", "FULL"),
                listOf(
                    "Communication Protocol",
                    "TLS (platform): platform default (Android API 24–35: TLS 1.0–1.3) [F4]; TLS (platform): 1.2; 1.3",
                    "observed", "FULL",
                ),
                listOf("Hardware", "Not applicable: software artefact (no quantum hardware)", "", "FULL"),
                listOf("Software Dependencies", "libcrypto.so; okhttp 4.12.0", "observed", "FULL"),
                listOf("Environmental Impact", "Not applicable: software artefact", "", "FULL"),
                listOf("Vulnerabilities", "Not assessed by CBOMatic (see vendor SBOM/VEX)", "", "FULL"),
                listOf("Attestations", "See signed cover letter", "", "FULL"),
                listOf("List", list, "observed", "FULL"),
                listOf("[CBOMatic] Package name", "com.example.bank", "observed", "FULL"),
                listOf("[CBOMatic] versionName", "4.2.0", "observed", "FULL"),
                listOf("[CBOMatic] versionCode", "420", "observed", "FULL"),
                listOf("[CBOMatic] Artefact SHA-256", Fx.SHA, "observed", "FULL"),
                listOf("[CBOMatic] Scanned signer certificate SHA-256", Fx.SIGNER_SHA, "observed", "FULL"),
                listOf("[CBOMatic] App-signing certificate SHA-256", f3, "", "FULL"),
                listOf("[CBOMatic] Artefact role", "shipped", "observed", "FULL"),
            ),
            data,
        )
    }

    @Test
    fun `the app-signing certificate in the inventory is declared, never observed`() {
        val inv = Fx.inventory().let { it.copy(subject = it.subject.copy(provenance = it.subject.provenance.copy(appSigningCertSha256 = "cd".repeat(32)))) }
        val data = TestCsv.data(TestCsv.parse(ProductCsv.write(Fx.ctx(inv)))).associate { it[0] to (it[1] to it[2]) }
        assertEquals("cd".repeat(32) to "declared", data["[CBOMatic] App-signing certificate SHA-256"])
    }

    @Test
    fun `declared product fields win over observed ones`() {
        val ctx = Fx.ctx {
            it.copy(product = ProductDeclarations(name = "PayKit", version = "4.2.0-sdk", license = "Proprietary", appSigningCertSha256 = "cd".repeat(32)))
        }
        val data = TestCsv.data(TestCsv.parse(ProductCsv.write(ctx))).associate { it[0] to (it[1] to it[2]) }
        assertEquals("PayKit" to "declared", data["Model Name"])
        assertEquals("4.2.0-sdk" to "declared", data["Version"])
        assertEquals("Proprietary" to "declared", data["License Information"])
        assertEquals(f3 to "", data["Vendor & Origin Information"])
        assertEquals("cd".repeat(32) to "declared", data["[CBOMatic] App-signing certificate SHA-256"])
    }
}
