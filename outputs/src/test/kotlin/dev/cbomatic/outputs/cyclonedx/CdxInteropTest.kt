package dev.cbomatic.outputs.cyclonedx

import dev.cbomatic.outputs.Fx
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import org.cyclonedx.model.Component
import org.cyclonedx.parsers.JsonParser

/**
 * Interop (§10 #11, Appendix B): cyclonedx-core-java 13.5.0 (test dependency only) parses our CBOM into its model.
 * Parsing only: its schema validation needs networknt 2.x (M0-08), so our own validator is the schema check.
 */
class CdxInteropTest {
    @Test
    fun `cyclonedx-core-java parses the CBOM into its model`() {
        val inv = Fx.inventory()
        val bom = JsonParser().parse(CdxTest.bytes(CdxTest.defaultCtx(Fx.ctx(inv) { it.copy(product = it.product.copy(author = "Compliance team")) })))
        assertEquals("1.7", bom.specVersion)
        assertEquals("urn:uuid:${CdxTest.FIXED_UUID}", bom.serialNumber)
        assertEquals("com.example.bank", bom.metadata.component.name)
        assertEquals(4, bom.metadata.toolChoice.components.size)
        assertEquals(inv.assets.size + inv.components.size, bom.components.size)
        val crypto = bom.components.filter { it.type == Component.Type.CRYPTOGRAPHIC_ASSET }
        assertEquals(inv.assets.size, crypto.size)
        crypto.forEach { assertNotNull(it.cryptoProperties, it.bomRef) }
        assertEquals(inv.assets.size + inv.components.size + 1, bom.dependencies.size)
        assertEquals(1, bom.compositions.size)
    }

    @Test
    fun `the reproducible CBOM parses too`() {
        val bom = JsonParser().parse(CycloneDxWriter.write(Fx.ctx()))
        assertEquals(null, bom.metadata.timestamp)
        assertEquals(Fx.inventory().assets.size + Fx.inventory().components.size, bom.components.size)
    }
}
