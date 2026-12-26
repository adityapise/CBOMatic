package dev.cbomatic.outputs.csv

import dev.cbomatic.api.AssetType
import dev.cbomatic.api.CaRole
import dev.cbomatic.api.CertRole
import dev.cbomatic.api.CertificateProps
import dev.cbomatic.api.QuantumStatus
import dev.cbomatic.api.Status
import dev.cbomatic.outputs.Fx
import dev.cbomatic.outputs.appendixt.AppendixTCsv
import java.nio.file.Files
import java.nio.file.Path
import java.time.Instant
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test

/**
 * Writes sample CSVs to `outputs/build/e10/` for owner TODO O7 / E10: open them in Excel and LibreOffice and check
 * the BOM, CR LF, a multi-line cell, ₹ and Devanagari. The sample adds one embedded certificate whose subject holds
 * Devanagari, ₹ and a line break, and a Devanagari app label and supplier, on top of the shared test inventory.
 */
class SampleCsvExportTest {
    @Test
    fun `write samples for the Excel check`() {
        val dir = Path.of("build", "e10")
        Files.createDirectories(dir)
        val ctx = sampleContext()
        val rows = Table9Rows(ctx)
        val files = mapOf(
            ProductCsv.FILE_NAME to ProductCsv.write(ctx, rows),
            "certin-algorithms.csv" to Table9Csv.write(ctx, Table9Group.ALGORITHMS, rows),
            "certin-keys.csv" to Table9Csv.write(ctx, Table9Group.KEYS, rows),
            "certin-certificates.csv" to Table9Csv.write(ctx, Table9Group.CERTIFICATES, rows),
            AppendixTCsv.FILE_NAME to AppendixTCsv.write(ctx, rows),
        )
        files.forEach { (name, bytes) -> Files.write(dir.resolve(name), bytes) }
        files.keys.forEach { assertTrue(Files.size(dir.resolve(it)) > 0) }
        val certs = String(files.getValue("certin-certificates.csv"), Charsets.UTF_8)
        assertTrue(INDIC_CN in certs, "the Devanagari / ₹ subject reaches the certificates sample")
        assertTrue("\r\nपंक्ति दो" in certs, "the line break inside the subject is written as CR LF")
    }

    private fun sampleContext(): OutputContext {
        val indic = Fx.asset(
            INDIC_CERT, AssetType.CERTIFICATE,
            CertificateProps(
                "1234567812345678123456781234567812345678123456781234567812345678", "02",
                "CN=$INDIC_CN\nपंक्ति दो,O=उदाहरण बैंक", "CN=$INDIC_CN\nपंक्ति दो,O=उदाहरण बैंक",
                Instant.parse("2024-01-01T00:00:00Z"), Instant.parse("2034-01-01T00:00:00Z"), listOf(CertRole.EMBEDDED), CaRole.LEAF,
                "pem", emptyList(), false, null, false, false,
            ),
            listOf(Fx.occ("assets/भुगतान.pem")), status = Status.QUANTUM_VULNERABLE, quantum = QuantumStatus.QUANTUM_VULNERABLE,
        )
        return Fx.ctx(Fx.inventory(Fx.allAssets() + indic)) {
            it.copy(appLabel = "उदाहरण बैंक ₹ भुगतान", product = ProductDeclarations(supplier = "उदाहरण फिनटेक प्रा. लि. (₹ payments)", origin = "भारत / India"))
        }
    }

    private companion object {
        const val INDIC_CERT = "cert:indic-sample:ffffffffffffffff"
        const val INDIC_CN = "भारतीय भुगतान ₹ परीक्षण"
    }
}
