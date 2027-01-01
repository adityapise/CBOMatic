package dev.cbomatic.engine.runner

import dev.cbomatic.api.OwnerHint
import dev.cbomatic.api.RawFinding
import dev.cbomatic.engine.policy.Fx
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.io.TempDir

/** A.5 `components-per-inventory`: the first components by ref are kept; the scan is then partial (`COMPONENT-CAP`). */
class ComponentCapTest {
    @TempDir
    lateinit var dir: Path

    /** Six native libraries, each its own component, all with the same algorithm. */
    private val calls: List<RawFinding> = (1..6).map { Fx.call("x", "SHA-256", api = "MessageDigest.getInstance", offset = it.toLong()).copy(componentHint = OwnerHint.NativeFile("lib/arm64-v8a/libfix$it.so")) }

    private fun write(name: String, cap: Int, findings: List<RawFinding> = calls, allowPartial: Boolean = false): TailFx.Written {
        val results = ResultCollector(1000, 100).apply { addFindings(findings, FindingSource("native", "lib")) }
        return TailFx.write(results, dir.resolve(name), maxComponents = cap, allowPartial = allowPartial)
    }

    private fun refs(w: TailFx.Written): List<String> = Json.parseToJsonElement(w.cbom).jsonObject.getValue("components").jsonArray.map { it.jsonObject }
        .filter { "cryptoProperties" !in it }.map { it.getValue("bom-ref").jsonPrimitive.content }

    @Test
    fun `at the cap nothing is reported`() {
        val all = refs(write("all", Int.MAX_VALUE))
        assertTrue(all.size >= calls.size, all.toString())
        val w = write("at", all.size)
        assertEquals(all, refs(w))
        assertEquals(emptyList(), w.diagnostics)
        assertTrue(w.signals.none { "COMPONENT-CAP" in it }, w.signals.toString())
        assertEquals(0, w.result.exitCode)
        assertTrue(w.result.scanComplete)
    }

    @Test
    fun `above the cap - the first by ref stay, diagnostic, signal, warning, partial scan and exit 4`() {
        val all = refs(write("all", Int.MAX_VALUE))
        val dropped = all.size - 2
        val w = write("above", 2)
        assertEquals(all.sorted().take(2), refs(w))
        assertEquals(listOf("COMPONENT-CAP BUDGET_EXCEEDED"), w.diagnostics)
        assertTrue("LIMIT-HIT: COMPONENT-CAP: $dropped components dropped above the component cap" in w.signals, w.signals.toString())
        assertTrue("$dropped components dropped above the component cap" in w.report)
        val warning = "CBM-W010 - partial scan, so some results are missing: $dropped components above the component cap are not listed. See the Coverage section."
        assertTrue(warning in w.result.warnings, w.result.warnings.toString())
        assertEquals(4 to listOf("PARTIAL"), w.result.exitCode to w.result.exitReasons)
        assertFalse(w.result.scanComplete)
    }

    @Test
    fun `the kept components do not depend on the order of the findings, and the CBOM refers to no dropped one`() {
        val a = write("a", 3)
        assertEquals(refs(a), refs(write("b", 3, calls.reversed())))
        val cbom = Json.parseToJsonElement(a.cbom).jsonObject
        val known = cbom.getValue("components").jsonArray.map { it.jsonObject.getValue("bom-ref").jsonPrimitive.content }.toSet()
        val targets = cbom.getValue("dependencies").jsonArray.map { it.jsonObject }
            .flatMap { d -> listOf("dependsOn", "provides").flatMap { k -> d[k]?.jsonArray.orEmpty().map { it.jsonPrimitive.content } } }
        assertEquals(emptyList(), targets.filterNot { it in known })
    }

    @Test
    fun `--allow-partial accepts it, the reason stays`() {
        val w = write("allowed", 2, allowPartial = true)
        assertEquals(0 to listOf("PARTIAL"), w.result.exitCode to w.result.exitReasons)
    }

    @Test
    fun `the bundled cap is 10 000 components`() {
        assertEquals(10_000, TestOptions.defaults.settings().objectLimits.componentsPerInventory)
    }
}
