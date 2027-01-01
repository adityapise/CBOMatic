package dev.cbomatic.engine.policy

import dev.cbomatic.api.Confidence
import dev.cbomatic.api.KeyTemplateFound
import dev.cbomatic.api.KeyTemplateProps
import dev.cbomatic.api.Location
import dev.cbomatic.api.Provenance
import dev.cbomatic.api.Usage
import dev.cbomatic.engine.attribute.ownerHint
import dev.cbomatic.engine.policy.Fx.hitIds
import dev.cbomatic.engine.policy.Fx.named
import dev.cbomatic.engine.supplement.Supplement
import dev.cbomatic.engine.supplement.SupplementAsset
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Supplement APPLY (§6.1, §8.9): declared never replaces observed; CONFLICT raises SUPPLEMENT-CONFLICT; orphans warn. */
class SupplementApplyTest {
    private val template = KeyTemplateFound(
        Location("classes.dex", "Lcom/example/app/Keys;->gen()V", 10), ownerHint("com.example.app.Keys"), Usage.CALLED, Confidence.HIGH, "dex", "auth_key", "AES",
        KeyTemplateProps("auth_key", 256, "explicit", listOf("ENCRYPT"), listOf("GCM"), listOf("NoPadding"), emptyList(), null, null, null, null),
    )

    private fun refOfTemplate(): String = Fx.run(listOf(template)).assets.single { it.bomRef.startsWith("keydef:") || it.type.name == "KEY_TEMPLATE" }.bomRef

    private fun runWith(vararg entries: SupplementAsset) = Fx.run(listOf(template), supplement = Supplement("0".repeat(64), entries.toList()))

    @Test
    fun `a declared value that differs from the observed one is a CONFLICT, both kept, SUPPLEMENT-CONFLICT hit`() {
        val ref = refOfTemplate()
        val a = runWith(SupplementAsset(ref, id = "other_key")).assets.single { it.bomRef == ref }
        assertEquals(Provenance.CONFLICT, a.provenance[SupplementAsset.ID])
        assertEquals("other_key", a.declared[SupplementAsset.ID])
        assertEquals("auth_key", (a.props as KeyTemplateProps).alias, "observed never replaced")
        assertTrue("SUPPLEMENT-CONFLICT" in a.hitIds())
    }

    @Test
    fun `an equal declared value is OBSERVED_AND_DECLARED, no conflict hit`() {
        val ref = refOfTemplate()
        val a = runWith(SupplementAsset(ref, id = "auth_key")).assets.single { it.bomRef == ref }
        assertEquals(Provenance.OBSERVED_AND_DECLARED, a.provenance[SupplementAsset.ID])
        assertTrue("SUPPLEMENT-CONFLICT" !in a.hitIds())
    }

    @Test
    fun `a field the artefact cannot show is DECLARED`() {
        val ref = refOfTemplate()
        val a = runWith(SupplementAsset(ref, state = "active", creationDate = "2026-01-01T00:00:00Z")).assets.single { it.bomRef == ref }
        assertEquals(Provenance.DECLARED, a.provenance[SupplementAsset.STATE])
        assertEquals(Provenance.DECLARED, a.provenance[SupplementAsset.CREATION])
        assertEquals("active", a.declared[SupplementAsset.STATE])
    }

    @Test
    fun `a bomRef that matches no asset is orphaned with CBM-W006`() {
        val r = runWith(SupplementAsset("keydef:gone:0123456789abcdef", state = "active"))
        assertEquals(listOf("keydef:gone:0123456789abcdef"), r.orphanedSupplementRefs)
        assertTrue(r.warnings.any { it.startsWith("CBM-W006") && it.contains("keydef:gone:0123456789abcdef") }, r.warnings.toString())
    }

    @Test
    fun `without a supplement every field stays observed`() {
        val a = Fx.run(listOf(template)).assets.named(refOfTemplate())
        assertTrue(a.provenance.isEmpty() && a.declared.isEmpty())
    }
}
