package dev.cbomatic.analyzers.native

import dev.cbomatic.analyzers.native.NativeTestSupport.apk
import dev.cbomatic.analyzers.native.NativeTestSupport.knowledge
import dev.cbomatic.analyzers.native.NativeTestSupport.lib
import dev.cbomatic.analyzers.native.NativeTestSupport.runAll
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.LibraryFound
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.Usage
import dev.cbomatic.fixtures.ElfBuilder
import dev.cbomatic.fixtures.ElfBuilder.Companion.PF_R
import dev.cbomatic.fixtures.ElfBuilder.Companion.PF_W
import dev.cbomatic.fixtures.ElfBuilder.Companion.PT_LOAD
import dev.cbomatic.fixtures.android.FakeContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** §5.6 version fingerprints (A.16 data, cut item 5) and PQC markers (CAPABILITY only). */
class NativeFingerprintTest {
    private fun scan(path: String, bytes: ByteArray, ctx: () -> FakeContext = { FakeContext(knowledge = knowledge) }): List<RawFinding> =
        runAll(apk(mapOf(path to bytes)), ctx).getValue(path).result.findings

    private fun libs(path: String, bytes: ByteArray) = scan(path, bytes).filterIsInstance<LibraryFound>()
    private fun markers(path: String, bytes: ByteArray) = scan(path, bytes).filterIsInstance<AlgorithmUse>()

    @Test
    fun `OpenSSL version string gives library openssl with its version`() {
        val f = libs("lib/arm64-v8a/libssl.so", lib("OpenSSL 1.1.1w  11 Sep 2023")).single()
        assertEquals(listOf("openssl", "1.1.1w", "native"), listOf(f.name, f.version, f.ecosystem))
        assertEquals(ComponentKind.NATIVE_LIB, f.kind)
        assertEquals(Usage.CAPABILITY, f.usage)
        assertEquals(OwnerHint.NativeFile("lib/arm64-v8a/libssl.so"), f.componentHint)
        assertEquals(listOf("fingerprint:openssl"), f.markers)
    }

    @Test
    fun `the first matching version in file order wins`() {
        assertEquals("1.0.2u", libs("lib/x86/libcrypto.so", lib("OpenSSL 1.0.2u  20 Dec 2019", "OpenSSL 3.0.15")).single().version)
    }

    @Test
    fun `BoringSSL is never versioned`() {
        val f = libs("lib/arm64-v8a/libfoo.so", lib("../../third_party/boringssl/src/crypto/fipsmodule/bcm.c")).single()
        assertEquals("boringssl", f.name)
        assertNull(f.version)
    }

    @Test
    fun `mbedTLS, wolfSSL, libsodium and SQLCipher`() {
        val found = libs("lib/arm64-v8a/libmix.so", lib("mbed TLS 3.6.2", "wolfSSL version 5.7.4", "sodium_version_string", "sqlcipher_export"))
        assertEquals(
            listOf("libsodium" to null, "mbedtls" to "3.6.2", "sqlcipher" to null, "wolfssl" to "5.7.4"),
            found.map { it.name to it.version },
        )
    }

    @Test
    fun `Cronet version comes from the file name`() {
        val f = libs("lib/arm64-v8a/libcronet.155.0.8059.16.so", lib("third_party/boringssl")).filter { it.name == "cronet" }.single()
        assertEquals("155.0.8059.16", f.version)
        assertNull(f.loc.offset)
    }

    @Test
    fun `disabled fingerprints do not match`() {
        assertTrue(libs("lib/arm64-v8a/librust.so", lib("/cargo/registry/src/ring-0.17.14/src/aead.rs")).none { it.name == "ring" })
    }

    @Test
    fun `strings in writable segments are not read`() {
        val b = ElfBuilder().segment(PT_LOAD, PF_R or PF_W, "\u0000OpenSSL 1.1.1w\u0000".toByteArray()).build()
        assertTrue(scan("lib/arm64-v8a/libssl.so", b).isEmpty())
    }

    @Test
    fun `PQC marker string is CAPABILITY with the fixed note, never CALLED, and counted once`() {
        val all = scan("lib/arm64-v8a/libcronet.so", lib("X25519MLKEM768", "MLKEM1024"))
        assertTrue(all.none { it.usage == Usage.CALLED })
        val m = all.filterIsInstance<AlgorithmUse>().single()
        assertEquals(ArgValue.Const("X25519MLKEM768"), m.rawAlgorithm)
        assertEquals(Usage.CAPABILITY, m.usage)
        assertEquals(PqcMarkerScanner.SINK, m.sinkApi)
        assertEquals(ArgValue.Const("library supports X25519MLKEM768; use in TLS not determinable statically"), m.params[PqcMarkerScanner.NOTE])
        assertEquals(OwnerHint.NativeFile("lib/arm64-v8a/libcronet.so"), m.componentHint)
    }

    @Test
    fun `TLS group names get the TLS wording, other markers the general wording`() {
        val notes = markers("lib/x86_64/libpq.so", lib("MLKEM768", "ML-DSA-65", "ML-KEM-768", "2.16.840.1.101.3.4.4.2"))
            .associate { (it.rawAlgorithm as ArgValue.Const).v to (it.params.getValue(PqcMarkerScanner.NOTE) as ArgValue.Const).v }
        assertEquals(
            mapOf(
                "2.16.840.1.101.3.4.4.2" to "library supports 2.16.840.1.101.3.4.4.2; use not determinable statically",
                "ML-DSA-65" to "library supports ML-DSA-65; use not determinable statically",
                "ML-KEM-768" to "library supports ML-KEM-768; use not determinable statically",
                "MLKEM768" to "library supports MLKEM768; use in TLS not determinable statically",
            ),
            notes,
        )
    }

    @Test
    fun `a shorter marker alone is reported`() {
        assertEquals(listOf("ML-DSA-65", "MLKEM768"), markers("lib/x86_64/libpq.so", lib("MLKEM768 group", "sig ML-DSA-65")).map { (it.rawAlgorithm as ArgValue.Const).v })
    }

    @Test
    fun `OID prefix markers report the whole OID, and only when it is longer than the prefix`() {
        val found = markers("lib/x86_64/libpq.so", lib("oid 2.16.840.1.101.3.4.4.2 kem", "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.1", "12.16.840.1.101.3.4.4.9"))
        assertEquals(listOf("2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.4.2"), found.map { (it.rawAlgorithm as ArgValue.Const).v })
    }

    @Test
    fun `DER OID bytes in read-only data report the dotted OID`() {
        val der = byteArrayOf(0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02)
        val b = ElfBuilder().segment(PT_LOAD, PF_R, byteArrayOf(0x30, 0x0d) + der + byteArrayOf(0x05, 0x00)).build()
        val m = markers("lib/arm64-v8a/libpq.so", b).single()
        assertEquals(ArgValue.Const("2.16.840.1.101.3.4.4.2"), m.rawAlgorithm)
        assertEquals(Usage.CAPABILITY, m.usage)
    }

    @Test
    fun `Kyber draft marker gives only a library note, no algorithm`() {
        val all = scan("lib/arm64-v8a/libcronet.119.0.6045.31.so", lib("X25519Kyber768Draft00", "third_party/boringssl"))
        assertTrue(all.none { it is AlgorithmUse })
        val draft = all.filterIsInstance<LibraryFound>().single { it.markers.any { m -> m.startsWith(PqcMarkerScanner.DRAFT_MARKER) } }
        assertEquals("libcronet.119.0.6045.31.so", draft.name)
        assertEquals(listOf("pqc-draft:X25519Kyber768Draft00"), draft.markers)
        assertEquals(listOf("boringssl", "cronet"), all.filterIsInstance<LibraryFound>().map { it.name }.filter { it != draft.name })
    }

    @Test
    fun `over the ELF byte budget the scan is truncated with MATERIAL-TRUNCATED and keeps what it read`() {
        val path = "lib/arm64-v8a/libssl.so"
        val run = runAll(apk(mapOf(path to lib("OpenSSL 1.1.1w", "X25519MLKEM768".padStart(64, '-'))))) {
            FakeContext(knowledge = knowledge, elfLoadBytesPerElf = 20)
        }.getValue(path).result
        assertEquals(listOf(NativeAnalyzer.MATERIAL_TRUNCATED), run.coverageSignals.map { it.code })
        assertEquals(null, run.coverageSignals.single().affects)
        assertEquals(listOf("openssl"), run.findings.map { (it as LibraryFound).name })
        assertTrue(run.diagnostics.isEmpty())
    }

    @Test
    fun `no knowledge, no fingerprints and no markers`() {
        assertTrue(scan("lib/arm64-v8a/libssl.so", lib("OpenSSL 1.1.1w", "X25519MLKEM768")) { FakeContext() }.isEmpty())
    }

    @Test
    fun `units are every so entry, nothing else`() {
        val view = apk(mapOf("lib/arm64-v8a/liba.so" to lib(), "assets/x/libb.SO" to lib(), "classes.dex" to ByteArray(4), "lib/arm64-v8a/readme.txt" to ByteArray(1)))
        assertEquals(listOf("assets/x/libb.SO", "lib/arm64-v8a/liba.so"), NativeAnalyzer().units(view, FakeContext()).map { it.key })
    }

    @Test
    fun `framework libraries are published as facts, libapp counted once across ABIs`() {
        val runs = runAll(
            apk(
                mapOf(
                    "lib/arm64-v8a/libapp.so" to lib("dart-snapshot-arm64-longer-string"),
                    "lib/armeabi-v7a/libapp.so" to lib("dart", is64 = false),
                    "lib/arm64-v8a/libflutter.so" to lib(),
                    "assets/libother.so" to lib(is64 = false),
                ),
            ),
        )
        val facts = runs.values.flatMap { it.ctx.facts(NativeAnalyzer.NATIVE_LIBS) }
        assertEquals("armeabi-v7a", facts.single { it.entry == "assets/libother.so" }.abi)
        assertEquals(listOf(null, "flutter-dart", "flutter-engine", "flutter-dart"), facts.map { it.framework })
        val once = NativeLibFact.frameworkLibs(facts)
        assertEquals(listOf("lib/arm64-v8a/libapp.so", "lib/arm64-v8a/libflutter.so"), once.map { it.entry })
    }
}
