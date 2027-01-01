package dev.cbomatic.engine.policy

import dev.cbomatic.api.AlgFlag
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.LibraryFound
import dev.cbomatic.api.Location
import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.Usage
import kotlin.test.Test
import kotlin.test.assertEquals

/** H07: the note of crypto-js asks to check for a text as key; it goes when a finding for that bundle already says so. */
class PassphraseNoteTest {
    private fun library(bundle: String) = LibraryFound(
        Location(bundle, null, null), OwnerHint.ScriptBundle(bundle), Usage.CAPABILITY, Confidence.LOW, "material", "crypto-js", null, "js",
        ComponentKind.LIBRARY, emptyList(), listOf(NOTE), listOf("CryptoJS"),
    )

    private fun call(bundle: String, vararg flags: AlgFlag, keySize: String? = null) = AlgorithmUse(
        Location(bundle, null, 12), OwnerHint.ScriptBundle(bundle), Usage.CALLED, Confidence.HIGH, "hermes", "CryptoJS.AES.encrypt",
        ArgValue.Const("AES"), null, sortedMapOf<String, ArgValue>("mode" to ArgValue.Const("CBC")).apply { if (keySize != null) put("keySize", ArgValue.Const(keySize)) }, flags.toList(), null,
    )

    private fun notes(vararg findings: RawFinding): Int {
        val pipeline = InventoryPipeline(Fx.knowledge, Fx.normaliser, RuleYamlLoader.bundled(), Fx.defaults, 1000)
        val out = pipeline.run(PipelineInput(findings.toList(), emptyList(), Fx.product, Fx.options(), Fx.subject, Fx.asOf, null))
        return out.componentNotes.count { it.hit.ruleId == NOTE }
    }

    @Test
    fun `the note goes only when each bundle has the finding`() {
        assertEquals(1, notes(library("a.bundle")))
        assertEquals(1, notes(library("a.bundle"), call("a.bundle")))
        assertEquals(1, notes(library("a.bundle"), library("b.bundle"), call("a.bundle", AlgFlag.PASSPHRASE_MD5_KDF)))
        assertEquals(0, notes(library("a.bundle"), call("a.bundle", AlgFlag.PASSPHRASE_MD5_KDF)))
        assertEquals(0, notes(library("a.bundle"), library("b.bundle"), call("a.bundle", AlgFlag.PASSPHRASE_MD5_KDF), call("b.bundle", AlgFlag.PASSPHRASE_MD5_KDF)))
    }

    @Test
    fun `the note stays when a call has a key that may be a text`() {
        val found = call("a.bundle", AlgFlag.PASSPHRASE_MD5_KDF)
        assertEquals(1, notes(library("a.bundle"), found, call("a.bundle")))
        assertEquals(0, notes(library("a.bundle"), found, call("a.bundle", keySize = "128")))
        assertEquals(0, notes(library("a.bundle"), found, call("b.bundle")))
    }

    private companion object {
        const val NOTE = "JS-CRYPTOJS-PASSPHRASE"
    }
}
