package dev.cbomatic.engine.merge

import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.EntropyClass
import dev.cbomatic.api.Location
import dev.cbomatic.api.Usage
import dev.cbomatic.engine.attribute.ownerHint
import dev.cbomatic.engine.policy.Fx
import dev.cbomatic.engine.policy.InventoryPipeline
import dev.cbomatic.engine.policy.PipelineInput
import dev.cbomatic.engine.policy.RuleYamlLoader
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** P20 (P16b open point): a DEX `KeyStore.load` with a constant password becomes the `KEYSTORE_CONST_PW` marker. */
class KeystoreConstPwMarkerTest {
    private val constPw = ArgValue.Secret(8, printable = true, entropy = EntropyClass.LOW)

    private fun load(password: ArgValue, cls: String = "zoo.cases.Kt036KeyStoreConstPw", usage: Usage = Usage.CALLED, api: String = "KeyStore.load") =
        AlgorithmUse(
            Location("classes.dex", "L${cls.replace('.', '/')};->m()V", 12), ownerHint(cls), usage, Confidence.HIGH, "dex", api,
            ArgValue.Runtime, null, sortedMapOf("password" to password), emptyList(), null,
        )

    private fun markers(r: MergeResult, kind: ComponentKind) = r.components.filter { it.component.kind == kind }.flatMap { it.markers }

    @Test
    fun `constant password on KeyStore load marks the calling component`() {
        val r = Fx.merge(listOf(load(constPw, cls = "com.example.app.Vault")))
        assertEquals(listOf(Merger.KEYSTORE_CONST_PW), markers(r, ComponentKind.APP))
    }

    @Test
    fun `password folded into KeyStore getInstance also marks`() {
        val r = Fx.merge(listOf(load(constPw, cls = "com.example.app.Vault", api = "KeyStore.getInstance")))
        assertEquals(listOf(Merger.KEYSTORE_CONST_PW), markers(r, ComponentKind.APP))
    }

    @Test
    fun `run-time password, capability use or another sink does not mark`() {
        val r = Fx.merge(
            listOf(
                load(ArgValue.Runtime, cls = "com.example.app.A"),
                load(constPw, cls = "com.example.app.B", usage = Usage.CAPABILITY),
                load(constPw, cls = "com.example.app.C", api = "PBEKeySpec"),
            ),
        )
        assertTrue(r.components.all { it.markers.isEmpty() }, r.components.toString())
    }

    @Test
    fun `the default pack raises FIND-KEYSTORE-CONST-PW on the APP component`() {
        val pipeline = InventoryPipeline(Fx.knowledge, Fx.normaliser, RuleYamlLoader.bundled(), Fx.defaults, 1000)
        val out = pipeline.run(PipelineInput(listOf(load(constPw, cls = "com.example.app.Vault")), emptyList(), Fx.product, Fx.options(), Fx.subject, Fx.asOf, null))
        val note = out.componentNotes.single { it.hit.ruleId == "FIND-KEYSTORE-CONST-PW" }
        assertTrue(note.componentRef.startsWith("comp:app:"), note.componentRef)
    }
}
