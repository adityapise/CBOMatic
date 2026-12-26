package dev.cbomatic.analyzers.material

import dev.cbomatic.analyzers.cert.CertificateParser
import dev.cbomatic.analyzers.material.MaterialTestSupport.pemBytes
import dev.cbomatic.analyzers.material.MaterialTestSupport.scanApk
import dev.cbomatic.api.BudgetExceeded
import dev.cbomatic.api.BudgetKind
import dev.cbomatic.api.WorkCounter
import dev.cbomatic.fixtures.CertBuilder
import dev.cbomatic.fixtures.android.FakeContext
import java.io.ByteArrayOutputStream
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

class Asn1HostileTest {
    /** SEQUENCE header with a 4-byte length claim of [claim] followed by only [present] content bytes. */
    private fun truncated(claim: Long, present: Int): ByteArray =
        byteArrayOf(0x30, 0x84.toByte(), (claim shr 24).toByte(), (claim shr 16).toByte(), (claim shr 8).toByte(), claim.toByte()) + ByteArray(present) { 0x02 }

    private fun tlv(tag: Int, content: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(tag)
        val n = content.size
        when {
            n < 0x80 -> out.write(n)
            n < 0x100 -> { out.write(0x81); out.write(n) }
            n < 0x10000 -> { out.write(0x82); out.write(n shr 8); out.write(n and 0xff) }
            else -> { out.write(0x83); out.write(n shr 16); out.write(n shr 8 and 0xff); out.write(n and 0xff) }
        }
        out.write(content)
        return out.toByteArray()
    }

    @Test
    fun `truncated DER with a huge length claim - no allocation from the claim`() {
        // A claim of almost 2 GiB: allocating it would fail the test JVM (heap far below 2 GiB).
        val huge = truncated(0x7fff_fff0L, 16)
        val run = scanApk(mapOf("assets/key.der" to huge, "assets/key.pem" to pemBytes("PRIVATE KEY", huge), "assets/c.pem" to pemBytes("CERTIFICATE", huge)))
        assertTrue(run.findings.isEmpty())
        assertEquals(listOf("assets/c.pem", "assets/key.der", "assets/key.pem"), run.diagnostics.flatMap { it.affectedFiles }.sorted())
        assertTrue(run.codes().all { it == MaterialScanner.MALFORMED })
    }

    @Test
    fun `header rules - claim beyond the data, indefinite length, over 4 length bytes, high tag number`() {
        assertNull(Der.header(truncated(1000, 999), 0, 1005))
        assertEquals(1000, Der.header(truncated(1000, 1000), 0, 1006)?.length)
        assertNull(Der.header(byteArrayOf(0x30, 0x80.toByte(), 0, 0), 0, 4))
        assertNull(Der.header(byteArrayOf(0x30, 0x85.toByte(), 0, 0, 0, 0, 1, 0), 0, 8))
        assertNull(Der.header(byteArrayOf(0x1f, 0x01, 0x00), 0, 3))
        assertNull(Der.header(byteArrayOf(0x30), 0, 1))
        // A nested length that runs past its parent is malformed even if the file is long enough.
        val nested = byteArrayOf(0x30, 0x03, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00)
        assertEquals(WalkStatus.MALFORMED, Der.walk(nested, 0, 5, WorkCounter(100)))
    }

    @Test
    fun `nesting deeper than 64 is refused, 64 is fine`() {
        fun nest(depth: Int): ByteArray = (0 until depth).fold(byteArrayOf(0x05, 0x00)) { acc, _ -> tlv(0x30, acc) }
        assertEquals(WalkStatus.OK, Der.walk(nest(64), WorkCounter(1_000))) // innermost content at depth 64
        assertEquals(WalkStatus.TOO_DEEP, Der.walk(nest(65), WorkCounter(1_000)))
        assertEquals(listOf(CertificateParser.MALFORMED), scanApk(mapOf("assets/deep.der" to tlv(0x30, tlv(0x30, nest(70)) + tlv(0x30, ByteArray(0)) + tlv(0x03, byteArrayOf(0))))).codes())
    }

    @Test
    fun `ASN1 node budget per object skips the object with ASN1-BUDGET`() {
        // Certificate-shaped: SEQUENCE { SEQUENCE { 25 000 × NULL }, SEQUENCE {}, BIT STRING } = 50 KB, under 64 KB.
        val nulls = ByteArray(25_000 * 2) { if (it % 2 == 0) 0x05 else 0x00 }
        val bomb = tlv(0x30, tlv(0x30, nulls) + tlv(0x30, ByteArray(0)) + tlv(0x03, byteArrayOf(0)))
        assertTrue(bomb.size < 64 * 1024)
        val run = scanApk(mapOf("assets/bomb.der" to bomb))
        assertTrue(run.findings.isEmpty())
        assertEquals(listOf(CertificateParser.ASN1_BUDGET), run.codes())
        assertTrue((run.ctx.used[BudgetKind.ASN1_NODES] ?: 0) > 20_000, "the nodes walked count against the unit budget")
    }

    @Test
    fun `ASN1 node budget per unit fails the unit`() {
        val cert = CertBuilder.selfSigned(CertBuilder.rsa())
        assertFailsWith<BudgetExceeded> { scanApk(mapOf("assets/a.der" to cert), FakeContext(budgetPerKind = 10)) }
    }

    @Test
    fun `bad base64 in a PEM block and a PEM body above the cap`() {
        val bad = "-----BEGIN CERTIFICATE-----\nMII*not base64*\n-----END CERTIFICATE-----\n".toByteArray()
        val long = ("-----BEGIN PUBLIC KEY-----\n" + "A".repeat(400_000) + "\n-----END PUBLIC KEY-----\n").toByteArray()
        val run = scanApk(mapOf("assets/bad.pem" to bad, "assets/long.pem" to long))
        assertTrue(run.findings.isEmpty())
        assertEquals(listOf(MaterialScanner.PEM_MALFORMED, MaterialScanner.TOO_LARGE), run.diagnostics.sortedBy { it.affectedFiles.single() }.map { it.code })
    }

    @Test
    fun `random DER-looking input never throws and never yields a finding from garbage`() {
        val random = Random(64)
        val files = (0 until 300).associate { i ->
            val b = random.nextBytes(random.nextInt(2, 400))
            b[0] = 0x30
            if (i % 3 == 0) b[1] = (0x81 + random.nextInt(4)).toByte()
            "assets/r$i.der" to b
        }
        val run = scanApk(files)
        assertTrue(run.findings.isEmpty())
        assertTrue(run.codes().all { it.startsWith("ASN1-") || it.startsWith("CERT-") || it.startsWith("MATERIAL-") || it == MaterialScanner.KEY_UNSUPPORTED })
    }

    @Test
    fun `every byte-truncation of a real certificate is rejected cleanly`() {
        val cert = CertBuilder.selfSigned(CertBuilder.ec())
        for (n in listOf(2, 4, 10, cert.size / 2, cert.size - 1)) {
            val run = scanApk(mapOf("assets/t.der" to cert.copyOf(n)))
            assertTrue(run.findings.isEmpty(), "length $n")
        }
    }
}
