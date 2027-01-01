package dev.cbomatic.analyzers.dex

import dev.cbomatic.analyzers.dex.DexTestSupport.apk
import dev.cbomatic.analyzers.dex.DexTestSupport.runAll
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.Usage
import dev.cbomatic.fixtures.android.DexBuilder
import kotlin.test.Test
import kotlin.test.assertEquals

/** §5.1.3 usage kinds from the DEX analyzer: chain DEX gives CALLED, DEX outside the ART chain gives CAPABILITY. */
class UsageKindTest {
    private val body = """
        const-string v0, "AES/GCM/NoPadding"
        ${Track.GET_CIPHER}
        return-void
    """

    private fun cipherDex(cls: String) = DexBuilder.dex(DexBuilder.cls(cls, body = body))

    @Test
    fun `app call site with a constant in the chain is CALLED, the same code off-chain is CAPABILITY`() {
        val runs = runAll(apk(mapOf("classes.dex" to cipherDex("Lcom/example/app/Crypto;"), "assets/plugin.dex" to cipherDex("Lcom/plugin/Crypto;"))))
        fun alg(key: String) = runs.getValue(key).result.findings.filterIsInstance<AlgorithmUse>().single()
        val chain = alg("classes.dex")
        assertEquals(Usage.CALLED to OwnerHint.CodePackage("com.example.app.Crypto"), chain.usage to chain.componentHint)
        assertEquals(Usage.CAPABILITY, alg("assets/plugin.dex").usage)
    }
}
