package dev.cbomatic.engine.policy

import dev.cbomatic.api.AssetType
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.Location
import dev.cbomatic.api.PrivateKeyFound
import dev.cbomatic.api.Usage
import dev.cbomatic.engine.attribute.ownerHint
import dev.cbomatic.engine.knowledge.KnowledgeLoader
import kotlin.test.Test
import kotlin.test.assertEquals

/** C12: the mark adds a sentence to a private key's finding and changes nothing else about it. */
class BundledKeyHitTest {
    private val pack = RuleYamlLoader.load(Fx.resource("/cbomatic/policy/default.yaml"), "default.yaml", custom = false)

    private fun key(hint: String) = PrivateKeyFound(Location("classes.dex", null, 4), ownerHint(hint), Usage.CONFIG, Confidence.HIGH, "material", "RSA", 2048, "c".repeat(64))

    private fun hit(hint: String) = Fx.run(listOf(key(hint), Fx.lib("okhttp", "okhttp3")), pack = pack).assets.single { it.type == AssetType.KEY }

    @Test
    fun `a marked private key keeps rule, severity and status and says to treat it as exposed`() {
        val app = hit("com.example.app.Vault")
        val bundled = hit("okhttp3.internal.X")
        assertEquals(true, bundled.storedOnlyInLibraryOrNativeFiles)
        assertEquals(false, app.storedOnlyInLibraryOrNativeFiles)
        assertEquals(app.status, bundled.status)
        assertEquals(app.ruleHits.map { it.ruleId to it.severity }, bundled.ruleHits.map { it.ruleId to it.severity })
        val added = " Treat it as exposed until whoever wrote that code, possibly you, confirms it is a public test key."
        assertEquals(app.ruleHits.map { it.whatToDo + added }, bundled.ruleHits.map { it.whatToDo })
    }
}
