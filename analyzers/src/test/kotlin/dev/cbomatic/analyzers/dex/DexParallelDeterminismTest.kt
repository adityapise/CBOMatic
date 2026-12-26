package dev.cbomatic.analyzers.dex

import dev.cbomatic.analyzers.dex.DexTestSupport.apk
import dev.cbomatic.api.AnalyzerResult
import dev.cbomatic.fixtures.android.DexBuilder
import dev.cbomatic.fixtures.android.FakeContext
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import kotlin.test.Test
import kotlin.test.assertEquals

class DexParallelDeterminismTest {
    private val view = apk(
        (1..8).associate { n ->
            val name = if (n == 1) "classes.dex" else "classes$n.dex"
            name to DexBuilder.dex(
                DexBuilder.cls("Lcom/bank/C$n;", body = "const-string v0, \"value-$n-abcdefghijklmnop\"\ninvoke-static {v0}, Ljava/security/MessageDigest;->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;\nreturn-void"),
                DexBuilder.cls("Lcom/bank/D$n;", superName = "Ljava/security/Provider;"),
            )
        } + ("assets/extra.dex" to DexBuilder.dex(DexBuilder.cls("Lx/Y;"))),
    )

    private fun run(jobs: Int): List<Triple<String, AnalyzerResult, List<DexFacts>>> {
        val a = DexAnalyzer()
        val pool = Executors.newFixedThreadPool(jobs)
        try {
            val futures = a.units(view, FakeContext()).map { u ->
                pool.submit(Callable { val c = FakeContext(); Triple(u.key, a.analyze(u, view, c), c.facts(DexAnalyzer.DEX_FACTS)) })
            }
            return futures.map { it.get() }.sortedBy { it.first }
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun `results are identical with jobs 1 and jobs 4`() {
        val one = run(1)
        repeat(3) { assertEquals(one, run(4)) }
        assertEquals(9, one.size)
    }

    @Test
    fun `call sites and classes come out in a stable order`() {
        val i1 = DexIndexer.build(view.bytes(view.entries().first { it.path == "classes3.dex" }, Long.MAX_VALUE), "classes3.dex")
        val i2 = DexIndexer.build(view.bytes(view.entries().first { it.path == "classes3.dex" }, Long.MAX_VALUE), "classes3.dex")
        assertEquals(i1.callSites, i2.callSites)
        assertEquals(i1.classes.keys.toList(), i1.classes.keys.sorted())
    }
}
