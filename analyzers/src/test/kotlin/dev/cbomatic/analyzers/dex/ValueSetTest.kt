package dev.cbomatic.analyzers.dex

import dev.cbomatic.analyzers.dex.Track.CIPHER
import dev.cbomatic.analyzers.dex.Track.GET_CIPHER
import dev.cbomatic.analyzers.dex.Track.arg
import dev.cbomatic.analyzers.dex.Track.c
import dev.cbomatic.analyzers.dex.Track.findings
import dev.cbomatic.analyzers.dex.Track.sites
import dev.cbomatic.api.AlgorithmUse
import dev.cbomatic.api.ArgValue
import dev.cbomatic.api.BudgetExceeded
import dev.cbomatic.api.Confidence
import dev.cbomatic.api.RawFinding
import dev.cbomatic.api.SecretKeyFound
import dev.cbomatic.fixtures.android.DexBuilder
import dev.cbomatic.fixtures.android.FakeContext
import dev.cbomatic.fixtures.android.MapArtifactView
import dev.cbomatic.api.InputKind
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json

/** Value sets (Appendix C step 1): joins, the 16-value cap, confidence, budgets and secrets. */
class ValueSetTest {
    /** A sparse-switch whose [n] cases each put a different transformation in v0. */
    private fun switchBody(n: Int) = buildString {
        appendLine("const-string v0, \"AES/GCM/NoPadding\"")
        appendLine("sparse-switch v7, :sw")
        appendLine("goto :use")
        for (i in 1 until n) {
            appendLine(":c$i")
            appendLine("const-string v0, \"ALG-$i\"")
            appendLine("goto :use")
        }
        appendLine(":use")
        appendLine(GET_CIPHER)
        appendLine("return-void")
        appendLine(":sw")
        appendLine(".sparse-switch")
        for (i in 1 until n) appendLine("  0x$i -> :c$i")
        appendLine(".end sparse-switch")
    }

    @Test
    fun `two branches give two possible values and MEDIUM confidence`() {
        val body = """
            const-string v0, "AES/CBC/PKCS5Padding"
            if-eqz v7, :other
            goto :use
            :other
            const-string v0, "AES/GCM/NoPadding"
            :use
            $GET_CIPHER
            return-void
        """
        val v = arg(sites(body), CIPHER, "getInstance", 0)
        assertEquals(ArgValue.Possible(listOf(c("AES/CBC/PKCS5Padding") as ArgValue.Const, c("AES/GCM/NoPadding") as ArgValue.Const)), v)
        assertEquals(Confidence.MEDIUM, (findings(body).single() as AlgorithmUse).confidence)
    }

    @Test
    fun `16 values are a set, 17 are runtime`() {
        assertEquals(16, (arg(sites(switchBody(16)), CIPHER, "getInstance", 0) as ArgValue.Possible).values.size)
        assertEquals(ArgValue.Runtime, arg(sites(switchBody(17)), CIPHER, "getInstance", 0))
        assertEquals(Confidence.LOW, (findings(switchBody(17)).single() as AlgorithmUse).confidence)
    }

    @Test
    fun `a constant is HIGH confidence`() {
        assertEquals(Confidence.HIGH, (findings("const-string v0, \"AES/GCM/NoPadding\"\n$GET_CIPHER\nreturn-void").single() as AlgorithmUse).confidence)
    }

    @Test
    fun `the per-method step budget leaves runtime arguments and counts the method once`() {
        val hit = mutableListOf<String>()
        val idx = DexIndexer.build(
            DexBuilder.dex(DexBuilder.cls("Lcom/bank/T;", body = switchBody(10), registers = 8)), "classes.dex", constStepsPerMethod = 5, onConstBudget = { hit += it },
        )
        assertEquals(listOf("Lcom/bank/T;->m()V"), hit)
        assertEquals(ArgValue.Runtime, arg(idx.callSites, CIPHER, "getInstance", 0))
    }

    @Test
    fun `a unit budget hit inside one method's tracking is deterministic`() {
        val bytes = DexBuilder.dex(DexBuilder.cls("Lcom/bank/T;", body = switchBody(16), registers = 8))
        var total = 0L
        val instructions = DexIndexer.build(bytes, "classes.dex") { total += it }.instructionCount
        assertTrue(total > instructions, "tracking steps count against the unit budget")
        val limit = instructions + 1
        fun at(): Long {
            var used = 0L
            val e = assertFailsWith<BudgetExceeded> {
                DexIndexer.build(bytes, "classes.dex") { n ->
                    used += n
                    if (used > limit) throw BudgetExceeded("DEX_INSTRUCTIONS")
                }
            }
            assertTrue(e.message!!.endsWith("DEX_INSTRUCTIONS"))
            return used
        }
        val first = at()
        repeat(3) { assertEquals(first, at()) }
        val ctx = FakeContext(budgetPerKind = limit)
        val view = MapArtifactView(InputKind.APK, mapOf("" to mapOf("classes.dex" to bytes)))
        val a = DexAnalyzer()
        assertFailsWith<BudgetExceeded> { a.analyze(a.units(view, ctx).single(), view, ctx) }
    }

    @Test
    fun `secret constants reach findings only as shapes`() {
        val canary = "Q7v-canary-PW-91"
        val findings: List<RawFinding> = findings(
            """
            const-string v5, "$canary"
            invoke-virtual {v5}, Ljava/lang/String;->getBytes()[B
            move-result-object v1
            const-string v3, "AES"
            new-instance v2, Ljavax/crypto/spec/SecretKeySpec;
            invoke-direct {v2, v1, v3}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V
            invoke-virtual {v5}, Ljava/lang/String;->toCharArray()[C
            move-result-object v1
            new-instance v2, Ljavax/crypto/spec/PBEKeySpec;
            invoke-direct {v2, v1}, Ljavax/crypto/spec/PBEKeySpec;-><init>([C)V
            return-void
            """,
        )
        val json = Json.encodeToString(ListSerializer(RawFinding.serializer()), findings)
        assertTrue(findings.any { it is SecretKeyFound })
        val hex = canary.toByteArray().joinToString("") { "%02x".format(it) }
        listOf(canary, hex).forEach { assertFalse(json.contains(it), "leaked $it") }
        assertEquals(16, findings.filterIsInstance<SecretKeyFound>().single().secret.length)
    }
}
