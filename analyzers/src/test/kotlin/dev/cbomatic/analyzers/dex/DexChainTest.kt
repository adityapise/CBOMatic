package dev.cbomatic.analyzers.dex

import dev.cbomatic.analyzers.dex.DexTestSupport.apk
import dev.cbomatic.analyzers.dex.DexTestSupport.dex
import dev.cbomatic.analyzers.dex.DexTestSupport.runAll
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.InputKind
import dev.cbomatic.fixtures.android.MapArtifactView
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class DexChainTest {
    @Test
    fun `classes, classes2 and classes5 - 5 is off-chain with a signal`() {
        val view = apk(mapOf("classes.dex" to dex("La;"), "classes2.dex" to dex("Lb;"), "classes5.dex" to dex("Le;")))
        val plan = DexSet.plan(view.entries())
        assertEquals(listOf("classes.dex", "classes2.dex"), plan.chain.map { it.path })
        assertEquals(listOf("classes5.dex"), plan.offChain.map { it.path })
        val runs = runAll(view)
        assertEquals(listOf("classes.dex", "classes2.dex", "classes5.dex"), runs.keys.toList())
        assertEquals(listOf(false, false, true), runs.values.map { it.facts.single().offChain })
        val s = runs.getValue("classes5.dex").result.coverageSignals.single()
        // A.15 DYNAMIC-LOAD forces REDUCED (P15).
        assertEquals(Triple("DYNAMIC-LOAD", listOf("classes5.dex"), CoverageLevel.REDUCED), Triple(s.code, s.entries, s.affects))
        assertEquals(emptyList(), runs.getValue("classes2.dex").result.coverageSignals)
    }

    @Test
    fun `classes1, assets and root DEX files are off-chain - no classes_dex means no chain`() {
        val files = mapOf("classes1.dex" to dex("La;"), "assets/plugin.dex" to dex("Lb;"), "root/x.DEX" to dex("Lc;"), "classes2.dex" to dex("Ld;"))
        val plan = DexSet.plan(apk(files).entries())
        assertEquals(emptyList(), plan.chain)
        assertEquals(listOf("assets/plugin.dex", "classes1.dex", "classes2.dex", "root/x.DEX"), plan.offChain.map { it.path })
    }

    @Test
    fun `AAB modules have their own chain under dex-slash`() {
        val view = MapArtifactView(
            InputKind.AAB,
            mapOf(
                "base/" to mapOf("dex/classes.dex" to dex("La;"), "dex/classes3.dex" to dex("Lc;"), "root/lib.dex" to dex("Lr;")),
                "pay/" to mapOf("dex/classes.dex" to dex("Lp;")),
            ),
        )
        val plan = DexSet.plan(view.entries())
        assertEquals(listOf("base/dex/classes.dex", "pay/dex/classes.dex"), plan.chain.map { it.display })
        assertEquals(listOf("base/dex/classes3.dex", "base/root/lib.dex"), plan.offChain.map { it.display })
        assertEquals("base/dex/classes.dex", runAll(view).getValue("base/dex/classes.dex").facts.single().entry)
    }

    @Test
    fun `apks splits each have a chain`() {
        val view = MapArtifactView(
            InputKind.APKS,
            mapOf("splits/base-master.apk" to mapOf("classes.dex" to dex("La;"), "classes2.dex" to dex("Lb;")), "splits/feature.apk" to mapOf("classes.dex" to dex("Lf;"))),
        )
        assertEquals(
            listOf("splits/base-master.apk!/classes.dex", "splits/base-master.apk!/classes2.dex", "splits/feature.apk!/classes.dex"),
            DexSet.plan(view.entries()).chain.map { it.display },
        )
        assertNull(runAll(view).values.flatMap { it.result.coverageSignals }.firstOrNull())
    }
}
