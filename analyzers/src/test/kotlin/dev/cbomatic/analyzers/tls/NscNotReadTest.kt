package dev.cbomatic.analyzers.tls

import dev.cbomatic.analyzers.manifest.MalformedResourceException
import dev.cbomatic.analyzers.manifest.ResRef
import dev.cbomatic.analyzers.manifest.ResolvedXml
import dev.cbomatic.analyzers.manifest.ResourceTable
import dev.cbomatic.analyzers.tls.TlsTestSupport.manifests
import dev.cbomatic.analyzers.tls.TlsTestSupport.model
import dev.cbomatic.analyzers.tls.TlsTestSupport.run
import dev.cbomatic.api.DiagnosticStatus
import dev.cbomatic.api.InputFact
import dev.cbomatic.api.ProtocolConfigFound
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** C21: when the app names its own network settings and they were not read, nothing is said about platform defaults. */
class NscNotReadTest {
    private fun check(table: ResourceTable?) {
        val r = run(manifests(model(minSdk = 24, targetSdk = 34), table)).result
        assertTrue(r.findings.none { it is ProtocolConfigFound || it is InputFact }, r.findings.toString())
        val d = r.diagnostics.single()
        assertEquals(Triple("NSC-NOT-READ", DiagnosticStatus.FAILED, listOf("AndroidManifest.xml")), Triple(d.code, d.status, d.affectedFiles))
    }

    @Test
    fun `refused table`() = check(null)

    @Test
    fun `refused file`() = check(object : ResourceTable by TlsTestSupport.FakeTable(emptyMap()) {
        override fun resolveXml(ref: ResRef): List<ResolvedXml> = throw MalformedResourceException("res/xml/nsc.xml", "not readable")
    })

    @Test
    fun `file not found`() = check(TlsTestSupport.FakeTable(emptyMap()))

    @Test
    fun `no reference - the defaults stay and nothing failed`() {
        val r = run(manifests(model(nsc = null), null)).result
        assertEquals(1, r.findings.count { it is ProtocolConfigFound })
        assertEquals(emptyList(), r.diagnostics)
    }
}
