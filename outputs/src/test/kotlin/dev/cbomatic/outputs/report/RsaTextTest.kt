package dev.cbomatic.outputs.report

import dev.cbomatic.api.ActionOwner
import dev.cbomatic.api.Asset
import dev.cbomatic.api.AssetType
import dev.cbomatic.api.Component
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.RelationKind
import dev.cbomatic.api.RsaToday
import dev.cbomatic.api.Severity
import dev.cbomatic.api.Status
import dev.cbomatic.outputs.Fx
import dev.cbomatic.outputs.TestCsv
import dev.cbomatic.outputs.findings.FindingsCsv
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test

/** F02b: the parts of the RSA texts that no scan in the other tests reaches. */
class RsaTextTest {
    private fun hit(id: String) = Fx.hit(id, Severity.HIGH, ActionOwner.VENDOR_NOW)

    private fun rsa(today: RsaToday, ref: String = Fx.RSA, vararg rules: String, comp: Component = Fx.APP): Asset = Fx.asset(
        ref, AssetType.ALGORITHM, Fx.alg("RSA-2048", "RSA", "RSA", "pke", keySize = 2048), listOf(Fx.occ("a.dex", comp)),
        hits = rules.map { hit(it) },
    ).copy(rsaToday = today)

    @Test
    fun `a file rule is never the reason for weak today`() {
        val a = rsa(RsaToday.WEAK_TODAY, rules = arrayOf("BANK-RSA", "FIND-JANUS-POLYGLOT", "SIGN-V32-STRIPPED"))
        assertEquals("WEAK TODAY: rule BANK-RSA", RsaText.today(a))
    }

    @Test
    fun `several rules that are not known to be weak are no reason for weak today`() {
        assertEquals("WEAK TODAY: at least one of the rules BANK-NOTE, BANK-RSA", RsaText.today(rsa(RsaToday.WEAK_TODAY, rules = arrayOf("BANK-NOTE", "BANK-RSA"))))
    }

    @Test
    fun `fine RSA in protector code is counted apart`() {
        val guard = Component("comp:protector:guard:0000000000000009", ComponentKind.PROTECTOR, "guard", null, null, "android", emptyList())
        val inv = Fx.inventory(listOf(rsa(RsaToday.FINE_TODAY, comp = guard)))
        val sentence = RsaText.sentence(ScanCounts(inv.copy(components = inv.components + guard)))
        assertTrue(sentence.orEmpty().endsWith("Not counted above: RSA entries in protector code that are fine today: 1."), sentence)
    }

    @Test
    fun `two entries with one name and one reason are told apart by their bomRef`() {
        val refs = listOf(Fx.RSA, Fx.SIG)
        val names = RsaText.openNames(refs.map { rsa(RsaToday.CHECK, it, "CHECK-RSA-RAW") })
        assertEquals(refs.map { "RSA-2048 (raw call) [$it]" }, names)
    }

    @Test
    fun `an RSA key row points to the algorithm row`() {
        val key = Fx.allAssets().single { it.bomRef == Fx.KEY }.copy(ruleHits = listOf(hit("BANK-KEY")), relations = sortedMapOf(RelationKind.ALGORITHM to listOf(Fx.RSA)))
        val rows = data(listOf(rsa(RsaToday.FINE_TODAY, rules = arrayOf("QV-RSA")), key))
        assertEquals("see the algorithm row", rows.single { it[0] == Fx.KEY }[4])
    }

    @Test
    fun `places left out by the cap are still counted`() {
        val places = hit("QV-RSA").copy(places = listOf(Fx.occ("b.dex")), placesOmitted = 4)
        val a = rsa(RsaToday.NO_USE).copy(ruleHits = listOf(places), rsaUseNotKnownAt = listOf(Fx.occ("c.dex")), rsaUseNotKnownOmitted = 5)
        assertTrue(data(listOf(a)).single().last().endsWith("Use not known at: c.dex (+5 more)."), data(listOf(a)).toString())
        val report = ReportMarkdown.text(Fx.ctx(Fx.inventory(listOf(a)))).replace("\\", "")
        assertTrue("Found at: `b.dex (+4 more)`" in report, report)
    }

    private fun data(assets: List<Asset>) = TestCsv.data(TestCsv.parse(FindingsCsv.write(Fx.ctx(Fx.inventory(assets, notes = emptyList())))))
}
