package dev.cbomatic.analyzers.material

import dev.cbomatic.analyzers.material.MaterialTestSupport.b64
import dev.cbomatic.analyzers.material.MaterialTestSupport.hex
import dev.cbomatic.analyzers.material.MaterialTestSupport.scanNative
import dev.cbomatic.api.CertificateFound
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.PinFound
import dev.cbomatic.api.PublicKeyFound
import dev.cbomatic.fixtures.CertBuilder
import dev.cbomatic.fixtures.ElfBuilder
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** §5.5 row "ELF read-only data": every ELF incl. libapp.so, PEM/DER/base64/hex detectors and the pin regex (E-2). */
class ElfMaterialTest {
    private val ec = CertBuilder.ec()

    private fun lib(vararg strings: String) = ElfBuilder().rodata(*strings).build()

    @Test
    fun `a base64 SPKI string in libapp so is a MEDIUM public key with the library path as hint`() {
        val run = scanNative(mapOf("lib/arm64-v8a/libapp.so" to lib("hello", b64(ec.public.encoded), "world")))
        val key = run.all<PublicKeyFound>().single()
        assertEquals(b64(ec.public.encoded), key.spkiBase64)
        assertEquals(Confidence.MEDIUM, key.confidence)
        assertEquals("lib/arm64-v8a/libapp.so", key.loc.file)
        assertEquals(OwnerHint.NativeFile("lib/arm64-v8a/libapp.so"), key.componentHint)
        assertEquals(MaterialAnalyzer.ID, key.analyzer)
        assertTrue(key.loc.offset!! > 0)
    }

    @Test
    fun `a PEM certificate with real line breaks and a hex SPKI are found`() {
        val cert = CertBuilder.selfSigned(ec, "CN=Native Pem")
        val other = CertBuilder.ec()
        val run = scanNative(mapOf("lib/armeabi-v7a/libfoo.so" to lib(MaterialTestSupport.pem("CERTIFICATE", cert), hex(other.public.encoded))))
        assertEquals("CN=Native Pem", run.all<CertificateFound>().single().details?.subject)
        assertEquals(setOf(b64(ec.public.encoded), b64(other.public.encoded)), run.all<PublicKeyFound>().map { it.spkiBase64 }.toSet())
        assertTrue(run.diagnostics.isEmpty(), run.codes().toString())
    }

    @Test
    fun `raw DER embedded between other bytes is found by the binary scan`() {
        val der = ec.public.encoded
        val data = byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x05) + ByteArray(7) { (it * 31).toByte() } + der + byteArrayOf(0x30, 0x7f, 0x01)
        val elf = ElfBuilder().segment(ElfBuilder.PT_LOAD, ElfBuilder.PF_R or ElfBuilder.PF_X, data).build()
        val key = scanNative(mapOf("lib/x86_64/libbin.so" to elf)).all<PublicKeyFound>().single()
        assertEquals(b64(der), key.spkiBase64)
        val at = elf.indices.first { i -> der.indices.all { elf[i + it] == der[it] } }
        assertEquals(at.toLong(), key.loc.offset)
    }

    @Test
    fun `writable segments are not read`() {
        val elf = ElfBuilder().segment(ElfBuilder.PT_LOAD, ElfBuilder.PF_R or ElfBuilder.PF_W, b64(ec.public.encoded).toByteArray()).build()
        assertTrue(scanNative(mapOf("lib/x86/librw.so" to elf)).findings.none { it.analyzer == MaterialAnalyzer.ID })
    }

    @Test
    fun `sha256 and sha1 pin strings give one pin set per file`() {
        val sha256 = "sha256/" + "A".repeat(42) + "Q="
        val sha1 = "sha1/" + "B".repeat(26) + "g="
        val run = scanNative(mapOf("lib/arm64-v8a/libpins.so" to lib("example.com", sha256, "x$sha1", sha1, sha256)))
        val pins = run.all<PinFound>().sortedBy { it.alg }
        assertEquals(listOf("sha1" to sha1.removePrefix("sha1/"), "sha256" to sha256.removePrefix("sha256/")), pins.map { it.alg to it.base64 })
        assertTrue(pins.all { it.source == ElfMaterial.SOURCE && it.pinSetSize == 2 && it.pinSetId == "elf:lib/arm64-v8a/libpins.so" })
        assertTrue(pins.all { it.hosts.isEmpty() && it.confidence == Confidence.MEDIUM })
    }

    @Test
    fun `noise strings give nothing`() {
        val run = scanNative(mapOf("lib/arm64-v8a/libnoise.so" to lib("A".repeat(100), "0123456789abcdef".repeat(5), "sha256/tooShort=")))
        assertTrue(run.findings.none { it.analyzer == MaterialAnalyzer.ID })
        assertTrue(run.diagnostics.isEmpty())
    }
}
