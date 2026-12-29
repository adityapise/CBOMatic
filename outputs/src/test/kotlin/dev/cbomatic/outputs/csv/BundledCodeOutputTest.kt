package dev.cbomatic.outputs.csv

import dev.cbomatic.api.Asset
import dev.cbomatic.api.AssetType
import dev.cbomatic.api.CaRole
import dev.cbomatic.api.CertRole
import dev.cbomatic.api.CertificateProps
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.Inventory
import dev.cbomatic.api.KeyKind
import dev.cbomatic.api.KeyProps
import dev.cbomatic.api.Status
import dev.cbomatic.api.Usage
import dev.cbomatic.outputs.Fx
import dev.cbomatic.outputs.appendixt.AppendixTCsv
import dev.cbomatic.outputs.cyclonedx.CycloneDxWriter
import dev.cbomatic.outputs.findings.FindingsCsv
import dev.cbomatic.outputs.html.SubmissionHtml
import dev.cbomatic.outputs.rbi.RbiCsv
import dev.cbomatic.outputs.report.ReportMarkdown
import java.io.ByteArrayOutputStream
import java.time.Instant
import java.util.UUID
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** C12: every output says where a marked key or certificate sits, and nothing else changes. */
class BundledCodeOutputTest {
    private val note = "The scan does not show whether the app uses it."
    private val foundIn = "[CBOMatic] Found only in library or native files"

    private val bundledKey = Fx.asset(
        "key:rsa-2048-private-key:abababababababab", AssetType.KEY, KeyProps("private-key", 2048, null, Fx.SPKI, KeyKind.EMBEDDED, null, true),
        listOf(Fx.occ("classes2.dex", Fx.OKHTTP, Usage.CONFIG), Fx.occ("lib/arm64-v8a/libcrypto.so", Fx.NATIVE, Usage.CONFIG)),
        status = Status.WEAK_NOW, hits = listOf(Fx.hit("FIND-PRIVATE-KEY", dev.cbomatic.api.Severity.CRITICAL, dev.cbomatic.api.ActionOwner.VENDOR_NOW)),
        keyAlgBase = "RSA",
    ).copy(storedOnlyInLibraryOrNativeFiles = true)

    private val bundledCert = Fx.asset(
        "cert:bundled-root:acacacacacacacac", AssetType.CERTIFICATE,
        CertificateProps(
            "c".repeat(64), "02", "CN=Bundled Root", "CN=Bundled Root", Instant.parse("2020-01-01T00:00:00Z"), Instant.parse("2040-01-01T00:00:00Z"),
            listOf(CertRole.TRUST_ANCHOR), CaRole.ROOT, "pem", emptyList(), false, null, false, false,
        ),
        listOf(Fx.occ("classes2.dex", Fx.OKHTTP, Usage.CONFIG)),
    ).copy(storedOnlyInLibraryOrNativeFiles = true)

    private fun inventory(marked: Boolean = true): Inventory {
        val extra = listOf(bundledKey, bundledCert).map { if (marked) it else it.copy(storedOnlyInLibraryOrNativeFiles = false) }
        val base = Fx.inventory(assets = Fx.allAssets() + extra)
        // Many other notes, as in a large app: the mark must not be one of the lines a cap cuts off.
        val signals = (10..49).map { CoverageSignal("PROTECTOR-NAMED:p$it", "other note $it", CoverageLevel.REDUCED, emptyList()) }
        return base.copy(coverage = base.coverage.copy(level = CoverageLevel.REDUCED, signals = signals))
    }

    private val ctx = Fx.ctx(inventory())
    private val rows = Table9Rows(ctx)

    private fun cells(group: Table9Group, ref: Asset, full: Boolean = false): Pair<List<String>, List<String>> {
        val c = Fx.ctx(inventory()) { it.copy(submissionColumns = SubmissionColumns.FULL.takeIf { full } ?: it.submissionColumns) }
        val r = Table9Rows(c)
        val (header, data) = Table9Csv.table(c, group, r)
        return header to data[r.rows(group).indexOfFirst { it.asset.bomRef == ref.bomRef }]
    }

    @Test
    fun `certificate and key tables end with where a bundled one was found`() {
        for ((group, asset, owners) in listOf(Triple(Table9Group.KEYS, bundledKey, "libcrypto.so; okhttp"), Triple(Table9Group.CERTIFICATES, bundledCert, "okhttp"))) {
            for (full in listOf(false, true)) {
                val (header, row) = cells(group, asset, full)
                assertEquals(foundIn, header.last())
                assertEquals(owners, row.last())
            }
            val (_, data) = Table9Csv.table(ctx, group, rows)
            assertEquals(1, data.count { it.last().isNotEmpty() })
        }
        assertFalse(foundIn in rows.header(Table9Group.ALGORITHMS))
        assertFalse(foundIn in rows.header(Table9Group.PROTOCOLS))
    }

    @Test
    fun `an empty certificate table has the column too`() {
        val c = Fx.ctx(Fx.inventory(assets = emptyList()))
        val (header, data) = Table9Csv.table(c, Table9Group.CERTIFICATES)
        assertEquals(foundIn, header.last())
        assertEquals(header.size, data.single().size)
    }

    @Test
    fun `findings and report say CONTAINED instead of CONFIG`() {
        val line = FindingsCsv.write(ctx).toString(Charsets.UTF_8).lines().single { "FIND-PRIVATE-KEY" in it }
        assertTrue(",CONTAINED," in line, line)
        assertFalse("CONFIG" in line, line)
        val report = ReportMarkdown.text(ctx)
        val block = report.substringAfter(bundledKey.bomRef.substringAfter(':')).substringBefore("###")
        assertTrue("CONTAINED" in report && note in report, block)
    }

    @Test
    fun `the CBOM carries the property only on marked assets`() {
        val text = CycloneDxWriter.write(ctx) { UUID(0, 0) }.toString(Charsets.UTF_8)
        assertEquals(2, Regex("cbomatic:storedOnlyInLibraryOrNativeFiles").findAll(text).count())
    }

    @Test
    fun `product list, Appendix-T and RBI count the bundled ones apart`() {
        val counts = "Keys: 5, of which 1 only stored in library or native files"
        val certs = "Certificates: 3, of which 1 only stored in library or native files"
        val product = ProductCsv.table(ctx, rows).second.flatten().single { it.startsWith("Algorithms: ") }
        assertTrue(counts in product && certs in product, product)
        val appendixT = AppendixTCsv.table(ctx, rows).second.map { it[3] }
        assertTrue("Keys: 5, of which 1 only stored in library or native files" in appendixT, appendixT.toString())
        assertTrue("Certificates: 3, of which 1 only stored in library or native files" in appendixT, appendixT.toString())
        val perAsset = AppendixTCsv.table(ctx.copy(appendixT = AppendixTMode.PER_ASSET), rows).second.map { it[3] }
        assertTrue("Only stored in library or native files: okhttp" in perAsset, perAsset.toString())
        val annexV = ByteArrayOutputStream().also { RbiCsv.writeAnnexV(ctx, rows, it) }.toString("UTF-8")
        assertTrue(counts in annexV && certs in annexV, annexV)
        val annexIII = ByteArrayOutputStream().also { RbiCsv.writeAnnexIII(ctx, rows, null, it) }.toString("UTF-8")
        val cert = annexIII.lines().single { bundledCert.bomRef in it }
        assertTrue("only stored in library or native files (okhttp)" in cert && "the scan does not show whether the app uses it" in cert, cert)
    }

    @Test
    fun `the note stands below the table, the disclaimer and the header stay in their rows`() {
        fun files(marked: Boolean): List<List<String>> {
            val c = Fx.ctx(inventory(marked))
            val r = Table9Rows(c)
            return listOf(Table9Csv.write(c, Table9Group.KEYS, r), Table9Csv.write(c, Table9Group.CERTIFICATES, r), AppendixTCsv.write(c, r), FindingsCsv.write(c, r))
                .map { it.toString(Charsets.UTF_8).lines() }
        }
        files(true).zip(files(false)).forEach { (with, without) ->
            assertEquals(without.take(3), with.take(3))
            assertTrue(with.drop(3).any { note in it }, with.toString())
        }
    }

    @Test
    fun `the note stands once beside the tables that carry the mark`() {
        val certCsv = Table9Csv.write(ctx, Table9Group.CERTIFICATES, rows).toString(Charsets.UTF_8)
        assertEquals(1, Regex(Regex.escape(note)).findAll(certCsv).count(), certCsv)
        val html = SubmissionHtml.text(ctx, rows)
        // Appendix-T, the key table and the certificate table.
        assertEquals(3, Regex(Regex.escape(note)).findAll(html).count())
        assertTrue(note in AppendixTCsv.write(ctx, rows).toString(Charsets.UTF_8))
        assertEquals(1, Regex(Regex.escape(note)).findAll(ReportMarkdown.text(ctx)).count())
        assertTrue(note in FindingsCsv.write(ctx, rows).toString(Charsets.UTF_8))
        for (text in listOf(certCsv, html, ReportMarkdown.text(ctx))) {
            val said = text.lines().filter { note in it }.joinToString().lowercase()
            assertFalse("unused" in said || "test key" in said.substringBefore("treat it"), said)
        }
    }

    @Test
    fun `without a marked asset no note and no count is added`() {
        val c = Fx.ctx(inventory(marked = false))
        val r = Table9Rows(c)
        val all = listOf(
            Table9Csv.write(c, Table9Group.CERTIFICATES, r), AppendixTCsv.write(c, r), FindingsCsv.write(c, r), SubmissionHtml.write(c, r),
            CycloneDxWriter.write(c) { UUID(0, 0) },
        ).joinToString("") { it.toString(Charsets.UTF_8) } + ReportMarkdown.text(c)
        assertFalse(note in all)
        assertFalse("only stored in library or native files" in all.lowercase())
        assertFalse("CONTAINED" in all)
    }

    @Test
    fun `a scanned library says library, not app`() {
        val inv = inventory()
        val library = inv.copy(subject = inv.subject.copy(kind = InputKind.AAR))
        val text = Table9Csv.write(Fx.ctx(library), Table9Group.CERTIFICATES).toString(Charsets.UTF_8)
        assertTrue("The scan does not show whether the library uses it." in text, text)
    }
}
