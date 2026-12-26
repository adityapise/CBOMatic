package dev.cbomatic.outputs.summary

import com.networknt.schema.InputFormat
import com.networknt.schema.SchemaLocation
import com.networknt.schema.SchemaRegistry
import com.networknt.schema.SpecificationVersion
import com.networknt.schema.resource.InputStreamSource
import com.networknt.schema.resource.ResourceLoader
import dev.cbomatic.api.ActionOwner
import dev.cbomatic.api.AssetType
import dev.cbomatic.api.Component
import dev.cbomatic.api.ComponentKind
import dev.cbomatic.api.ComponentNote
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.RunExit
import dev.cbomatic.api.Severity
import dev.cbomatic.api.TopActionRef
import dev.cbomatic.api.Usage
import dev.cbomatic.outputs.Fx
import java.time.Instant
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class SummaryJsonTest {
    private val durations = sortedMapOf("analyzers" to 30L, "ingest" to 5L, "total" to 40L, "writers" to 5L)
    private val outputs = listOf("internal/summary.json", "READ-ME-FIRST.txt", "submission/cbom.cdx.json")

    private val schema by lazy {
        val loader = ResourceLoader { iri ->
            if (iri.toString() == SCHEMA_ID) InputStreamSource { requireNotNull(javaClass.getResourceAsStream("/summary-a9/summary.schema.json")) } else null
        }
        SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_7) { b ->
            b.schemaLoader { l -> l.fetchRemoteResources(false).resourceLoaders { r -> r.values { it.add(0, loader) } } }
        }.getSchema(SchemaLocation.of(SCHEMA_ID))
    }

    private fun errors(text: String): List<String> =
        schema.validate(text, InputFormat.JSON) { ctx -> ctx.executionConfig { it.formatAssertionsEnabled(true) } }.map { "${it.instanceLocation} ${it.message}" }

    private fun text(reproducible: Boolean, configure: (dev.cbomatic.outputs.csv.OutputContext) -> dev.cbomatic.outputs.csv.OutputContext = { it }): String {
        val ctx = configure(Fx.ctx { it.copy(reproducible = reproducible, timestamp = Instant.parse("2027-04-16T09:30:00Z")) })
        return SummaryJson.write(ctx, outputs, if (reproducible) null else durations).toString(Charsets.UTF_8)
    }

    private fun parse(t: String): JsonObject = Json.parseToJsonElement(t).jsonObject

    @Test
    fun `default and reproducible files validate against the A_9 schema`() {
        assertEquals(emptyList(), errors(text(reproducible = false)))
        assertEquals(emptyList(), errors(text(reproducible = true)))
    }

    @Test
    fun `durations only in default mode and timestamp null with --reproducible`() {
        val d = parse(text(reproducible = false))
        assertEquals("{\"total\":40,\"ingest\":5,\"analyzers\":30,\"writers\":5}", d["durationsMs"].toString())
        assertEquals("2027-04-16T09:30:00Z", d["run"]!!.jsonObject["timestamp"]!!.jsonPrimitive.content)
        val r = parse(text(reproducible = true))
        assertFalse("durationsMs" in r)
        assertEquals(JsonNull, r["run"]!!.jsonObject["timestamp"])
        // Durations handed in by mistake are still dropped in reproducible mode.
        val ctx = Fx.ctx { it.copy(reproducible = true) }
        assertFalse(SummaryJson.write(ctx, outputs, durations).toString(Charsets.UTF_8).contains("durationsMs"))
    }

    @Test
    fun `keys follow the A_9 order with 2-space indent and LF`() {
        val t = text(reproducible = false)
        assertEquals(
            listOf("schemaVersion", "tool", "input", "run", "coverage", "counts", "topActions", "exit", "warnings", "diagnostics", "outputs", "durationsMs"),
            parse(t).keys.toList(),
        )
        assertTrue(t.startsWith("{\n  \"schemaVersion\": 1,\n  \"tool\": {\n    \"version\""), t.take(80))
        assertFalse(t.contains('\r'))
        assertTrue(t.endsWith("}\n"))
        assertEquals(listOf("READ-ME-FIRST.txt", "internal/summary.json", "submission/cbom.cdx.json"), parse(t)["outputs"]!!.jsonArray.map { it.jsonPrimitive.content })
    }

    @Test
    fun `counts cover CALLED and CONFIG assets with every enum key present`() {
        val c = parse(text(reproducible = true))["counts"]!!.jsonObject
        // 14 assets; ML-KEM is CAPABILITY only.
        assertEquals(13, c["assets"]!!.jsonPrimitive.int)
        assertEquals(1, c["capabilities"]!!.jsonPrimitive.int)
        assertEquals(1, c["componentNotes"]!!.jsonPrimitive.int)
        assertEquals(0, c["protectorFindings"]!!.jsonPrimitive.int)
        val q = c["byQuantumStatus"]!!.jsonObject
        assertEquals(listOf("QUANTUM_VULNERABLE", "QUANTUM_RESISTANT", "PQC", "HYBRID", "UNKNOWN"), q.keys.toList())
        assertEquals(0, q["PQC"]!!.jsonPrimitive.int)
        assertEquals(0, c["byStatus"]!!.jsonObject["HYBRID"]!!.jsonPrimitive.int)
        val sev = c["bySeverity"]!!.jsonObject
        assertEquals(1, sev["CRITICAL"]!!.jsonPrimitive.int)
        assertEquals(1, sev["HIGH"]!!.jsonPrimitive.int)
        assertEquals(1, sev["MEDIUM"]!!.jsonPrimitive.int) // the okhttp component note
        val va = c["byVendorAction"]!!.jsonObject
        assertEquals(2, va["Fix before release"]!!.jsonPrimitive.int)
        assertEquals(1, va["Depends on a library owner"]!!.jsonPrimitive.int)
        assertEquals("{\"algorithms\":4,\"keys\":4,\"protocols\":2,\"certificates\":2}", c["byGroup"].toString())
    }

    @Test
    fun `PROTECTOR findings are counted apart`() {
        val guard = Component("comp:protector:dexguard:000000000000000f", ComponentKind.PROTECTOR, "DexGuard", null, null, "android", emptyList())
        val asset = Fx.asset(
            "alg:aes-128-ecb:ffffffffffffffff", AssetType.ALGORITHM, Fx.alg("AES-128-ECB", "AES/ECB", "AES", "block-cipher"),
            listOf(Fx.occ("classes.dex", guard, Usage.CALLED)), hits = listOf(Fx.hit("WEAK-ECB", Severity.MEDIUM, ActionOwner.LIBRARY_OWNER)),
        )
        val base = Fx.inventory(assets = Fx.allAssets() + asset, notes = listOf(ComponentNote(guard.ref, Fx.hit("LIB-X", Severity.LOW, ActionOwner.LIBRARY_OWNER))))
        val inv = base.copy(components = (base.components + guard).sortedBy { it.ref })
        val c = parse(SummaryJson.write(Fx.ctx(inv), outputs, null).toString(Charsets.UTF_8))["counts"]!!.jsonObject
        assertEquals(13, c["assets"]!!.jsonPrimitive.int)
        assertEquals(2, c["protectorFindings"]!!.jsonPrimitive.int)
        assertEquals(0, c["componentNotes"]!!.jsonPrimitive.int)
        assertEquals(1, c["bySeverity"]!!.jsonObject["LOW"]!!.jsonPrimitive.int) // QV-RSA only; the protector note is apart
        assertEquals(0, c["bySeverity"]!!.jsonObject["MEDIUM"]!!.jsonPrimitive.int) // WEAK-ECB in protector code is apart (no okhttp note here)
    }

    @Test
    fun `a missing scan log or bundle is noted without touching anything else`() {
        val before = text(reproducible = false)
        fun note(summary: ByteArray, vararg missing: String) =
            SummaryJson.withMissingOutputs(summary, RunExit(3, listOf("OUTPUT_NOT_WRITABLE"), missing.toList()), "CBM-W011")
        val once = note(before.toByteArray(), "app_cbom.zip", "internal/scan.log")
        val after = once.toString(Charsets.UTF_8)
        assertEquals(after, note(note(before.toByteArray(), "app_cbom.zip"), "app_cbom.zip", "internal/scan.log").toString(Charsets.UTF_8), "a second call replaces the first")
        assertEquals(emptyList(), errors(after))
        val a = parse(before)
        val b = parse(after)
        assertEquals(a.keys.toList(), b.keys.toList())
        assertEquals(setOf("exit", "warnings", "diagnostics"), a.keys.filter { a[it] != b[it] }.toSet())
        val w011 = "\"code\":\"CBM-W011\",\"meaning\":\"the CBOM and reports are complete, but another file could not be written. " +
            "Close programs using the folder and run again if you need the file.\""
        assertEquals(
            "{\"code\":3,\"meaning\":\"app_cbom.zip and internal/scan.log could not be written; the CBOM and reports are complete. " +
                "Close programs using the folder and run again if you need the file.\",\"reasons\":[\"OUTPUT_NOT_WRITABLE\"]}",
            b["exit"].toString(),
        )
        assertEquals("[{$w011}]", b["warnings"].toString())
        assertEquals(
            "{\"analyzer\":\"cli\",$w011,\"status\":\"FAILED\",\"affectedFiles\":[\"app_cbom.zip\",\"internal/scan.log\"]}",
            b["diagnostics"]!!.jsonArray.last().toString(),
        )
        assertTrue(after.startsWith("{\n  \"schemaVersion\": 1,\n") && after.endsWith("}\n"))
    }

    @Test
    fun `every exit reason, warning codes, top actions and coverage share`() {
        val inv0 = Fx.inventory(level = CoverageLevel.MINIMAL)
        val inv = inv0.copy(
            runInfo = inv0.runInfo.copy(
                exitCode = 4, exitReasons = listOf("PARTIAL", "COVERAGE_MINIMAL", "FAIL_ON_HIGH"),
                warnings = listOf("CBM-W010 scan incomplete", "CBM-W003 Coverage MINIMAL: …", "CBM-W003 again"),
            ),
        )
        val tops = (1..7).map { TopActionRef(Fx.RSA, Fx.hit("R$it", Severity.HIGH, ActionOwner.VENDOR_NOW)) } + TopActionRef("alg:none:0", Fx.hit("X", Severity.HIGH, ActionOwner.VENDOR_NOW))
        val d = parse(SummaryJson.write(Fx.ctx(inv) { it.copy(topActions = tops) }, outputs, null).toString(Charsets.UTF_8))
        val exit = d["exit"]!!.jsonObject
        assertEquals("4" to "[\"PARTIAL\",\"COVERAGE_MINIMAL\",\"FAIL_ON_HIGH\"]", exit["code"].toString() to exit["reasons"].toString())
        assertTrue(exit["meaning"]!!.jsonPrimitive.content.startsWith("partial scan: "), exit.toString())
        val warnings = d["warnings"]!!.jsonArray.map { it.jsonObject }
        assertEquals(listOf("CBM-W003", "CBM-W010"), warnings.map { it["code"]!!.jsonPrimitive.content })
        assertTrue(warnings.all { it["meaning"]!!.jsonPrimitive.content.isNotBlank() })
        val top = d["topActions"]!!.jsonArray.map { it.jsonObject }
        assertEquals(listOf("R1", "R2", "R3", "R4", "R5"), top.map { it["ruleId"]!!.jsonPrimitive.content })
        assertEquals("RSA-1024", top.first()["asset"]!!.jsonPrimitive.content)
        val cov = d["coverage"]!!.jsonObject
        assertEquals("97.40", cov["codeBytesShare"]!!.jsonPrimitive.content)
        assertEquals("MINIMAL", cov["level"]!!.jsonPrimitive.content)
        assertEquals("MINIMAL", cov["signals"]!!.jsonArray.single().jsonObject["affects"]!!.jsonPrimitive.content)
    }

    @Test
    fun `run-local options are dropped and option paths keep only the file name`() {
        val inv0 = Fx.inventory()
        val opts = sortedMapOf(
            "jobs" to "4", "output" to "C:\\Users\\x\\out", "temp-dir" to "/home/x/tmp", "policy" to "C:\\Users\\x\\my-pack.yaml",
            "supplement" to "/home/x/supp.yaml", "fail-on" to "none", "fail-on-coverage" to "minimal",
        )
        val inv = inv0.copy(runInfo = inv0.runInfo.copy(effectiveOptions = opts))
        val t = SummaryJson.write(Fx.ctx(inv), outputs, null).toString(Charsets.UTF_8)
        assertEquals(
            "{\"fail-on\":\"none\",\"fail-on-coverage\":\"minimal\",\"policy\":\"my-pack.yaml\",\"supplement\":\"supp.yaml\"}",
            parse(t)["run"]!!.jsonObject["effectiveOptions"].toString(),
        )
        assertFalse(t.contains("Users") || t.contains("/home/"), t)
        assertEquals(emptyList(), errors(t))
    }

    private companion object {
        const val SCHEMA_ID = "urn:cbomatic:test:summary-a9"
    }
}
