package dev.cbomatic.outputs

import dev.cbomatic.api.AssetType
import dev.cbomatic.outputs.csv.Table9Csv
import dev.cbomatic.outputs.csv.Table9Group
import dev.cbomatic.outputs.cyclonedx.CdxTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** A block cipher that encrypts always has a mode: one that was not read is "not determined", never "CERT-In defines no value" (H08b). */
class BlockCipherModeTest {
    private val des = Fx.asset(
        "alg:3des:0000000000000001", AssetType.ALGORITHM, Fx.alg("3DES", "3DES", "3DES", "block-cipher", functions = listOf("decrypt", "encrypt")),
        listOf(Fx.occ("classes.dex")),
    )
    private val ctx = Fx.ctx(Fx.inventory(assets = listOf(des), notes = emptyList()))

    @Test
    fun `the Table 9 cell says that the mode was not determined`() {
        val row = TestCsv.data(TestCsv.parse(Table9Csv.write(ctx, Table9Group.ALGORITHMS))).single()
        assertEquals("not determined [F2]", row[3])
    }

    @Test
    fun `the CBOM marks the mode as unobservable`() {
        val component = CdxTest.component(CdxTest.valid(CdxTest.defaultCtx(ctx)), des.bomRef)
        val names = component.getValue("properties").jsonArray.map { it.jsonObject.getValue("name").jsonPrimitive.content }
        assertEquals(1, names.count { it == "cbomatic:unobservable:algorithmProperties.mode" }, names.toString())
    }
}
