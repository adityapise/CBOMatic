package dev.cbomatic.analyzers.native

import dev.cbomatic.analyzers.native.NativeTestSupport.knowledge
import dev.cbomatic.analyzers.native.NativeTestSupport.lib
import dev.cbomatic.analyzers.native.NativeTestSupport.runAll
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.AnalysisOptions
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.LibraryFound
import dev.cbomatic.api.RawFinding
import dev.cbomatic.engine.attribute.Attributor
import dev.cbomatic.fixtures.android.MapArtifactView
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** §5.6: the same library in several ABIs (and config splits) is one component with one occurrence per ABI. */
class AbiMergeTest {
    private val options = AnalysisOptions(emptyList(), false, false, "unknown", null)

    private fun findings(view: MapArtifactView): List<RawFinding> = runAll(view).values.flatMap { it.result.findings }

    @Test
    fun `libssl with OpenSSL 1_1_1w in two ABIs is one component, two occurrences, EOL signal`() {
        val view = NativeTestSupport.apk(
            mapOf(
                "lib/arm64-v8a/libssl.so" to lib("OpenSSL 1.1.1w  11 Sep 2023"),
                "lib/armeabi-v7a/libssl.so" to lib("OpenSSL 1.1.1w  11 Sep 2023", is64 = false),
            ),
        )
        val raw = findings(view)
        val result = Attributor(knowledge).attribute(raw, emptyList(), null, options)
        val openssl = result.libraries.single()
        assertEquals(listOf("openssl", "1.1.1w"), listOf(openssl.name, openssl.version))
        assertEquals(ComponentKind.NATIVE_LIB, openssl.kind)
        // The raw signal LIB-EOL-OPENSSL matches on (A.4: library openssl, version glob 1.0.* / 1.1.1*).
        assertTrue(checkNotNull(openssl.version).startsWith("1.1.1"))
        val occurrences = result.findings.filter { it.finding is LibraryFound }
        assertEquals(listOf("lib/arm64-v8a/libssl.so", "lib/armeabi-v7a/libssl.so"), occurrences.map { it.finding.loc.file }.sorted())
        assertEquals(1, occurrences.map { it.owner }.distinct().size)
    }

    @Test
    fun `config splits of an apks merge the same way, and markers share the native owner`() {
        val view = MapArtifactView(
            InputKind.APKS,
            mapOf(
                "splits/base-arm64_v8a.apk" to mapOf("lib/arm64-v8a/libcronet.155.0.8059.16.so" to lib("X25519MLKEM768", "third_party/boringssl")),
                "splits/base-x86_64.apk" to mapOf("lib/x86_64/libcronet.155.0.8059.16.so" to lib("X25519MLKEM768", "third_party/boringssl")),
            ),
        )
        val raw = findings(view)
        val result = Attributor(knowledge).attribute(raw, emptyList(), null, options)
        assertEquals(listOf("boringssl", "cronet"), result.libraries.map { it.name })
        assertEquals("155.0.8059.16", result.libraries.single { it.name == "cronet" }.version)
        val markers = result.findings.filter { it.finding is AlgorithmUse }
        assertEquals(
            listOf("splits/base-arm64_v8a.apk!/lib/arm64-v8a/libcronet.155.0.8059.16.so", "splits/base-x86_64.apk!/lib/x86_64/libcronet.155.0.8059.16.so"),
            markers.map { it.finding.loc.file }.sorted(),
        )
        // Knowledge glob libcronet.*.so: one owner, the Cronet library.
        assertEquals(listOf("Cronet"), markers.map { it.owner.name }.distinct())
    }
}
