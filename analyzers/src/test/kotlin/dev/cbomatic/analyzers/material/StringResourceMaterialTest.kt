package dev.cbomatic.analyzers.material

import dev.cbomatic.analyzers.manifest.ManifestAnalyzer
import dev.cbomatic.analyzers.manifest.ManifestData
import dev.cbomatic.analyzers.manifest.ManifestFacts
import dev.cbomatic.analyzers.manifest.ManifestSet
import dev.cbomatic.analyzers.manifest.ResRef
import dev.cbomatic.analyzers.manifest.ResolvedFile
import dev.cbomatic.analyzers.manifest.ResolvedXml
import dev.cbomatic.analyzers.manifest.ResourceTable
import dev.cbomatic.analyzers.material.MaterialTestSupport.b64
import dev.cbomatic.api.CertificateFound
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.PublicKeyFound
import dev.cbomatic.api.RawFinding
import dev.cbomatic.fixtures.CertBuilder
import dev.cbomatic.fixtures.android.FakeContext
import dev.cbomatic.fixtures.android.MapArtifactView
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** (cut item 4) §5.5 row "String resources": default-configuration `@string/…` values, MEDIUM. */
class StringResourceMaterialTest {
    private class Strings(private val values: Map<String, String>) : ResourceTable {
        override fun resolveXml(ref: ResRef): List<ResolvedXml> = emptyList()
        override fun resolveFile(ref: ResRef): List<ResolvedFile> = emptyList()
        override fun name(id: Int): ResRef? = null
        override fun strings(): Sequence<Pair<String, String>> = values.toList().asSequence()
        override fun poolStrings(): Sequence<String> = values.values.asSequence()
        override fun xmlResources(): List<ResRef> = emptyList()
    }

    private val model = ManifestData("com.bank", 1, "1.0", 24, 34, false, null, true, null, null, null, emptyList(), emptyList(), emptyList(), null, false)

    private fun run(kind: InputKind, tables: Map<String, Map<String, String>>): List<RawFinding> {
        val ctx = FakeContext()
        val files = tables.keys.associateWith { c -> mapOf(ManifestAnalyzer.tablePath(c) to byteArrayOf(0)) }
        val facts = tables.mapValues { (c, v) -> ManifestFacts(c, ManifestAnalyzer.manifestPath(c), model, Strings(v), "00") }
        ctx.publish(ManifestAnalyzer.MANIFESTS, ManifestSet(facts.toSortedMap(), tables.keys.first()))
        val view = MapArtifactView(kind, files)
        return ctx.run(StringResourceMaterialAnalyzer(), view).flatMap { it.findings }
    }

    @Test
    fun `a base64 SPKI in a string resource is a MEDIUM public key named by the resource`() {
        val spki = b64(CertBuilder.ec().public.encoded)
        val found = run(InputKind.APK, mapOf("" to mapOf("public_key" to spki, "app_name" to "Bank")))
        val key = found.filterIsInstance<PublicKeyFound>().single()
        assertEquals(spki, key.spkiBase64)
        assertEquals(Confidence.MEDIUM, key.confidence)
        assertEquals("resources.arsc", key.loc.file)
        assertEquals("@string/public_key", key.loc.symbol)
        assertEquals(MaterialAnalyzer.ID, key.analyzer)
    }

    @Test
    fun `a PEM certificate in an AAB module's resources pb is found`() {
        val cert = CertBuilder.selfSigned(CertBuilder.ec(), "CN=Res Pem")
        val found = run(InputKind.AAB, mapOf("base/" to mapOf("server_cert" to MaterialTestSupport.pem("CERTIFICATE", cert))))
        val c = found.filterIsInstance<CertificateFound>().single()
        assertEquals("CN=Res Pem", c.details?.subject)
        assertEquals("base/resources.pb", c.loc.file)
        assertEquals("@string/server_cert", c.loc.symbol)
    }

    @Test
    fun `short and non-material strings give nothing`() {
        assertTrue(run(InputKind.APK, mapOf("" to mapOf("a" to "hello", "b" to "x".repeat(200), "c" to "A".repeat(96)))).isEmpty())
    }
}
